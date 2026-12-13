// Confirmation integration tests use Unix shell shims and file modes.
#![cfg(unix)]

//! CLI-level coverage for bounded `rm` confirmation input.
mod common;

use common::{assert_fail, assert_success, setup};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn open_confirmation_stdin_times_out_without_deleting_vm() {
    let env = setup("rm-confirm-timeout");
    let create = env.run(&["create", &env.vm], &[]);
    assert_success(&create, "create VM before confirmation timeout");
    let conf = env.state_dir().join(format!("{}.conf", env.vm));
    assert!(conf.is_file());

    let mut child = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
        .args(["rm", &env.vm])
        .env("HOME", env.tmp.join("home"))
        .env("VMCRATE_STATE_DIR", env.state_dir())
        .env("VMCRATE_BACKEND", "tart")
        .env("VMCRATE_LOCALE", "en")
        .env("VMCRATE_TART_BIN", &env.shim)
        .env("VMCRATE_FAKE_DIR", env.tmp.join("fake"))
        .env("VMCRATE_ALLOWED_MOUNT_ROOTS", &env.tmp)
        .env("VMCRATE_CONFIRM_TIMEOUT_SECONDS", "1")
        .env(
            "PATH",
            format!(
                "{}:{}",
                env.tmp.join("fakebin").display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rm with an open stdin pipe");
    let stdin = child.stdin.take().expect("confirmation stdin pipe");
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    let status = child.try_wait().unwrap();
    assert!(
        status.is_some(),
        "rm did not return after its confirmation timeout"
    );
    drop(stdin);
    let output = child.wait_with_output().expect("collect rm output");
    assert_fail(&output, "rm confirmation timeout");
    assert!(
        conf.is_file(),
        "VM metadata was removed after confirmation timeout"
    );
    assert!(
        !env.calls_log()
            .lines()
            .any(|line| line.starts_with("delete "))
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("timed out waiting for confirmation"),
        "{stderr}"
    );
}

#[test]
fn invalid_confirmation_timeout_fails_before_waiting_or_deleting() {
    let env = setup("rm-confirm-invalid-timeout");
    let create = env.run(&["create", &env.vm], &[]);
    assert_success(&create, "create VM before invalid confirmation timeout");
    let conf = env.state_dir().join(format!("{}.conf", env.vm));

    let output = env.run_with_stdin(
        &["rm", &env.vm],
        &[("VMCRATE_CONFIRM_TIMEOUT_SECONDS", "0")],
        None,
        None,
    );
    assert_fail(&output, "invalid confirmation timeout");
    assert!(conf.is_file());
    assert!(
        !env.calls_log()
            .lines()
            .any(|line| line.starts_with("delete "))
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("must be a positive integer"));
}

#[test]
fn null_stdin_cancels_confirmation_without_deleting_vm() {
    let env = setup("rm-confirm-null-stdin");
    let create = env.run(&["create", &env.vm], &[]);
    assert_success(&create, "create VM before null stdin confirmation");
    let conf = env.state_dir().join(format!("{}.conf", env.vm));

    let output = env.run_with_stdin(&["rm", &env.vm], &[], Some(Stdio::null()), None);
    assert_success(&output, "rm with null stdin cancels");
    assert!(String::from_utf8_lossy(&output.stdout).contains("cancelled"));
    assert!(conf.is_file(), "VM metadata was removed after empty EOF");
    assert!(
        !env.calls_log()
            .lines()
            .any(|line| line.starts_with("delete "))
    );
}
