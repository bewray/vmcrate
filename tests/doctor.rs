// Doctor integration tests use Unix shell shims and file-mode checks.
#![cfg(unix)]

//! Read-only single-VM doctor checks against the fake Tart executable.
mod common;

use common::setup;
use std::fs;
use std::os::unix::fs::PermissionsExt;

fn add_vm(env: &common::Env, backend: &str, backend_state: Option<&str>) {
    fs::write(
        env.state_dir().join(format!("{}.conf", env.vm)),
        format!("BACKEND={backend}\nSSH_PASSWORD=credential-sentinel\n"),
    )
    .unwrap();
    if let Some(state) = backend_state {
        let fake = env.tmp.join("fake");
        fs::write(fake.join("names"), format!("{}\n", env.vm)).unwrap();
        fs::write(fake.join(format!("state.{}", env.vm)), format!("{state}\n")).unwrap();
    }
}

fn add_journal_record(env: &common::Env, id: &str, result: &str, version: i32) {
    let root = env.state_dir().join("operation-journal");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let dir = root.join(&env.vm);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let record = format!(
        "format_version = {version}\nop_id = \"{id}\"\ncreated_unix_ns = \"1\"\naction = \"start\"\nvm = \"{}\"\nbackend = \"tart\"\nresult = \"{result}\"\n",
        env.vm
    );
    let path = dir.join(format!("{id}.toml"));
    fs::write(&path, record).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn doctor_reports_checked_backend_states_without_mutation() {
    let env = setup("doctor-stopped");
    add_vm(&env, "tart", Some("stopped"));

    let out = env.run(&["doctor", "--name", &env.vm], &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("metadata: readable"), "{stdout}");
    assert!(stdout.contains("backend: tart"), "{stdout}");
    assert!(stdout.contains("state: stopped"), "{stdout}");
    assert!(stdout.contains("result: healthy"), "{stdout}");
    assert!(!stdout.contains("credential-sentinel"), "{stdout}");
    assert_eq!(
        env.calls_log().lines().count(),
        1,
        "only a status query is allowed"
    );

    let before = env.calls_log();
    let out = env.run(&["doctor", "--name", &env.vm], &[]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(env.calls_log(), format!("{before}list\n"));
}

#[test]
fn doctor_distinguishes_missing_entry_and_unrecognized_state() {
    let env = setup("doctor-missing");
    add_vm(&env, "tart", None);
    let out = env.run(&["doctor", "--name", &env.vm], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("backend_entry_missing"));

    let env = setup("doctor-unknown");
    add_vm(&env, "tart", Some("mysterious"));
    let out = env.run(&["doctor", "--name", &env.vm], &[]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("state: unknown"), "{stdout}");
    assert!(stdout.contains("backend_state_unrecognized"), "{stdout}");
    assert!(
        !stdout.contains("mysterious"),
        "raw backend state must not be echoed: {stdout}"
    );
}

#[test]
fn doctor_does_not_probe_missing_or_invalid_metadata_or_print_its_contents() {
    let env = setup("doctor-no-metadata");
    let out = env.run(&["doctor", "--name", &env.vm], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("metadata_unavailable"));
    assert!(
        env.calls_log().is_empty(),
        "metadata absence must not trigger registry queries"
    );

    let env = setup("doctor-invalid-backend");
    fs::write(
        env.state_dir().join(format!("{}.conf", env.vm)),
        "BACKEND=secret-sentinel\nSSH_PASSWORD=credential-sentinel\n",
    )
    .unwrap();
    let out = env.run(&["doctor", "--name", &env.vm], &[]);
    assert_eq!(out.status.code(), Some(1));
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(output.contains("backend_metadata_invalid"), "{output}");
    assert!(!output.contains("secret-sentinel"), "{output}");
    assert!(!output.contains("credential-sentinel"), "{output}");
    assert!(
        env.calls_log().is_empty(),
        "invalid backend metadata must not be probed"
    );
}

#[test]
fn doctor_reports_query_failure_without_claiming_missing_or_stopped() {
    let env = setup("doctor-query-error");
    add_vm(&env, "tart", Some("stopped"));
    let failing = env.tmp.join("failing-tart");
    fs::write(
        &failing,
        "#!/bin/sh\n[ \"$1\" = --version ] && exit 0\nexit 7\n",
    )
    .unwrap();
    fs::set_permissions(&failing, fs::Permissions::from_mode(0o755)).unwrap();
    let out = env.run(
        &["doctor", "--name", &env.vm],
        &[("VMCRATE_TART_BIN", failing.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("state: unknown"), "{stdout}");
    assert!(
        stdout.contains("backend_query_failed_or_timed_out"),
        "{stdout}"
    );
    assert!(!stdout.contains("state: stopped"), "{stdout}");
}

#[test]
fn doctor_distinguishes_unavailable_backend_from_a_status_query_error() {
    let env = setup("doctor-backend-unavailable");
    add_vm(&env, "tart", None);
    let out = env.run(
        &["doctor", "--name", &env.vm],
        &[("VMCRATE_TART_BIN", "/path/that/does/not/exist")],
    );
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("backend_unavailable"), "{stdout}");
    assert!(
        !stdout.contains("backend_query_failed_or_timed_out"),
        "{stdout}"
    );
}

#[test]
fn doctor_requires_the_name_option() {
    let env = setup("doctor-usage");
    let out = env.run(&["doctor"], &[]);
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--name"));
}

// ---- host hypervisor diagnostics (A3.2) -------------------------------------

/// Linux hosts: vetu presence follows the shim, and the KVM facility lines
/// stay gone (they rode the removed openvmm backend path, R0.3).
#[cfg(target_os = "linux")]
#[test]
fn doctor_host_checks_report_vetu_on_linux() {
    let env = setup("doctor-host-linux");
    add_vm(&env, "vetu", Some("stopped"));
    let out = env.run(
        &["doctor", "--name", &env.vm],
        &[("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap())],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("host_check vetu: pass"), "{stdout}");
    assert!(
        !stdout.contains("host_check kvm"),
        "the KVM facility diagnostics rode the removed openvmm path: {stdout}"
    );
}

/// Host diagnostics are emitted on every verdict path — including the early
/// return for unavailable VM metadata.
#[test]
fn doctor_prints_host_checks_even_when_vm_metadata_is_unavailable() {
    let env = setup("doctor-host-no-metadata");
    let out = env.run(&["doctor", "--name", &env.vm], &[]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("metadata_unavailable"), "{stdout}");
    assert!(
        stdout.contains("host_check "),
        "host diagnostics must precede the VM verdict: {stdout}"
    );
}

#[test]
fn doctor_reports_unfinished_intent_separately_from_healthy_backend() {
    let env = setup("doctor-journal-pending");
    add_vm(&env, "tart", Some("running"));
    add_journal_record(&env, "a1-1", "prepared", 1);
    let before = env.calls_log();
    let out = env.run(&["doctor", "--name", &env.vm], &[]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("state: running"), "{stdout}");
    assert!(stdout.contains("backend_result: healthy"), "{stdout}");
    assert!(
        stdout.contains("operation: unfinished_intent_observed"),
        "{stdout}"
    );
    assert!(
        stdout.contains("result: unhealthy (unfinished_intent_observed)"),
        "{stdout}"
    );
    assert_eq!(env.calls_log(), format!("{before}list\n"));
}

#[test]
fn doctor_retains_both_backend_failure_and_unfinished_journal_observation() {
    let env = setup("doctor-journal-and-backend");
    add_vm(&env, "tart", Some("running"));
    add_journal_record(&env, "b2-2", "prepared", 1);
    let failing = env.tmp.join("failing-tart");
    fs::write(
        &failing,
        "#!/bin/sh\n[ \"$1\" = --version ] && exit 0\nexit 7\n",
    )
    .unwrap();
    fs::set_permissions(&failing, fs::Permissions::from_mode(0o755)).unwrap();
    let out = env.run(
        &["doctor", "--name", &env.vm],
        &[("VMCRATE_TART_BIN", failing.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("backend_result: unhealthy (backend_query_failed_or_timed_out)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("operation: unfinished_intent_observed"),
        "{stdout}"
    );
}

#[test]
fn doctor_rejects_corrupt_unsupported_and_oversized_journal_without_echoing_values() {
    for (label, record) in [
        ("corrupt", "credential-sentinel = [".to_owned()),
        (
            "unsupported",
            "format_version = 999\nop_id = \"unsupported-1\"\nsecret = \"credential-sentinel\"\n"
                .to_owned(),
        ),
        (
            "oversized",
            format!("secret = \"{}\"\n", "credential-sentinel".repeat(900)),
        ),
    ] {
        let env = setup(&format!("doctor-journal-{label}"));
        add_vm(&env, "tart", Some("stopped"));
        let dir = env.state_dir().join("operation-journal").join(&env.vm);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(
            env.state_dir().join("operation-journal"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("bad-1.toml");
        fs::write(&path, record).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let out = env.run(&["doctor", "--name", &env.vm], &[]);
        assert_eq!(out.status.code(), Some(1), "{label}");
        let output = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(output.contains("operation: invalid"), "{label}: {output}");
        assert!(output.contains("journal_invalid"), "{label}: {output}");
        assert!(!output.contains("credential-sentinel"), "{label}: {output}");
    }
}

#[test]
fn doctor_reports_journal_unavailable_and_keeps_absent_journal_compatible() {
    let env = setup("doctor-journal-unavailable");
    add_vm(&env, "tart", Some("stopped"));
    fs::write(env.state_dir().join("operation-journal"), "not a directory").unwrap();
    let out = env.run(&["doctor", "--name", &env.vm], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("operation: unavailable"));

    let env = setup("doctor-journal-absent");
    add_vm(&env, "tart", Some("stopped"));
    let out = env.run(&["doctor", "--name", &env.vm], &[]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("operation: clean"), "{stdout}");
    assert!(stdout.contains("result: healthy"), "{stdout}");
}
