// Journal integration tests use Unix shell shims and file modes.
#![cfg(unix)]

//! Dispatcher-level operation journal coverage using only fake backends.
mod common;

use common::{assert_fail, assert_success, setup};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn records(env: &common::Env, vm: &str) -> Vec<PathBuf> {
    let dir = env.state_dir().join("operation-journal").join(vm);
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<_> = entries.map(|entry| entry.unwrap().path()).collect();
    paths.sort();
    paths
}

fn record_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn named_create_start_and_stop_record_only_safe_dispatch_outcomes() {
    let env = setup("journal-lifecycle");
    let secret = "journal-password-sentinel";

    let create = env.run(&["create", &env.vm, "--pass", secret], &[]);
    assert_success(&create, "journaled create");
    let create_records = records(&env, &env.vm);
    assert_eq!(create_records.len(), 1);
    let create_text = record_text(&create_records[0]);
    assert!(create_text.contains("action = \"create\""), "{create_text}");
    assert!(
        create_text.contains("result = \"returned_success\""),
        "{create_text}"
    );
    assert!(
        !create_text.contains(secret),
        "journal leaked command secret"
    );
    assert!(
        !create_text.contains("SSH_PASSWORD"),
        "journal leaked config field"
    );

    // The fake backend starts the VM, then a zero IP wait makes the CLI return
    // code 1. The journal records that exact return code without claiming the
    // VM stayed stopped or that start had no side effects.
    let start = env.run(&["start", &env.vm], &[("VMCRATE_IP_WAIT_SECONDS", "0")]);
    assert_eq!(start.status.code(), Some(1));
    let start_text = record_text(&records(&env, &env.vm)[1]);
    assert!(start_text.contains("action = \"start\""), "{start_text}");
    assert!(
        start_text.contains("result = \"returned_nonzero\""),
        "{start_text}"
    );
    assert!(start_text.contains("exit_code = 1"), "{start_text}");

    // Repeating start reaches the command and returns an error because the
    // fake VM is running. Raw error text is not persisted.
    let repeated = env.run(&["start", &env.vm], &[]);
    assert_fail(&repeated, "repeated start");
    let all = records(&env, &env.vm);
    let error_text = record_text(&all[2]);
    assert!(error_text.contains("action = \"start\""), "{error_text}");
    assert!(
        error_text.contains("result = \"returned_error\""),
        "{error_text}"
    );
    assert!(
        !error_text.contains("already running"),
        "raw error was persisted"
    );

    let stop = env.run(&["stop", &env.vm], &[]);
    assert_success(&stop, "journaled stop");
    let all = records(&env, &env.vm);
    let stop_text = record_text(&all[3]);
    assert!(stop_text.contains("action = \"stop\""), "{stop_text}");
    assert!(
        stop_text.contains("result = \"returned_success\""),
        "{stop_text}"
    );
    assert!(all.iter().all(|path| !record_text(path).contains(secret)));
}

#[test]
fn journal_creation_failure_prevents_backend_dispatch() {
    let env = setup("journal-fail-closed");
    let journal_path = env.state_dir().join("operation-journal");
    fs::write(&journal_path, "not a directory").unwrap();

    let out = env.run(&["create", &env.vm], &[]);
    assert_fail(&out, "create with unavailable journal");
    assert!(
        env.calls_log().is_empty(),
        "backend ran before the intent was durable: {}",
        env.calls_log()
    );
    assert!(
        journal_path.is_file(),
        "failure path should preserve the original file"
    );
}

#[test]
fn abrupt_cli_death_leaves_prepared_record() {
    let env = setup("journal-interrupted");
    fs::write(
        env.state_dir().join(format!("{}.conf", env.vm)),
        "BACKEND=tart\nOS=macos\n",
    )
    .unwrap();

    // This fake executable only kills its direct CLI parent during the
    // backend status query. It has no child processes and runs in this test's
    // isolated state directory.
    let killer = env.tmp.join("kill-cli-on-query.sh");
    fs::write(
        &killer,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ] || [ \"$1\" = \"-v\" ]; then echo fake; exit 0; fi\nif [ \"$1\" = \"list\" ]; then kill -KILL \"$PPID\"; fi\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&killer, fs::Permissions::from_mode(0o700)).unwrap();

    let out = env.run(
        &["start", &env.vm],
        &[("VMCRATE_TART_BIN", killer.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), None, "CLI was expected to die by signal");
    let observed = records(&env, &env.vm);
    assert_eq!(observed.len(), 1);
    let text = record_text(&observed[0]);
    assert!(text.contains("action = \"start\""), "{text}");
    assert!(text.contains("result = \"prepared\""), "{text}");
}
