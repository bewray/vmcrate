// Lifecycle tests use Unix shell shims and file-mode checks.
#![cfg(unix)]

//! Narrow lifecycle regressions against fake backend CLIs.
mod common;

use common::{assert_fail, assert_success, setup};
use std::fs;
use std::os::unix::fs::PermissionsExt;

fn failing_stop_wrapper(env: &common::Env, mode: &str) -> String {
    let wrapper = env.tmp.join(format!("tart-stop-{mode}"));
    let script = match mode {
        "fail" => format!(
            "#!/bin/bash\nif [ \"$1\" = stop ]; then echo 'simulated stop failure' >&2; exit 23; fi\nexec {:?} \"$@\"\n",
            env.shim
        ),
        "stuck" => format!(
            "#!/bin/bash\nif [ \"$1\" = stop ]; then exit 0; fi\nexec {:?} \"$@\"\n",
            env.shim
        ),
        "hang" => format!(
            "#!/bin/bash\nif [ \"$1\" = stop ]; then exec sleep 5; fi\nexec {:?} \"$@\"\n",
            env.shim
        ),
        "list-hang" => format!(
            "#!/bin/bash\nif [ \"$1\" = list ]; then exec sleep 5; fi\nexec {:?} \"$@\"\n",
            env.shim
        ),
        "list-empty" => format!(
            "#!/bin/bash\nif [ \"$1\" = list ]; then exit 0; fi\nexec {:?} \"$@\"\n",
            env.shim
        ),
        _ => unreachable!(),
    };
    fs::write(&wrapper, script).unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    wrapper.to_string_lossy().into_owned()
}

fn create_and_start(env: &common::Env) {
    let create = env.run(&["create", &env.vm], &[]);
    assert_success(&create, "create");
    let start = env.run(&["start", &env.vm], &[]);
    assert_success(&start, "start");
}

#[test]
fn already_running_start_does_not_update_resources_or_sanitized_mounts() {
    let env = setup("start-preflight");
    let project = env.project("sanitized", &[("src/main.rs", "fn main() {}\n")]);
    let create = env.run(
        &[
            "create",
            &env.vm,
            "--mount",
            &format!("{}:work:sanitize", project.display()),
        ],
        &[],
    );
    assert_success(&create, "create sanitized mount");
    fs::write(env.tmp.join(format!("fake/state.{}", env.vm)), "running\n").unwrap();

    let start = env.run(&["start", &env.vm], &[]);
    assert_fail(&start, "start already-running VM");
    let error = String::from_utf8_lossy(&start.stderr);
    assert!(error.contains("already running"), "{error}");
    let calls = env.calls_log();
    assert!(!calls.contains(&format!("set {} --cpu", env.vm)), "{calls}");
    assert!(!env.state_dir().join("sync").join(&env.vm).exists());
}

#[test]
fn unexpected_start_state_does_not_update_resources_or_sanitized_mounts() {
    let env = setup("start-unexpected-state");
    let project = env.project("sanitized", &[("src/main.rs", "fn main() {}\n")]);
    let create = env.run(
        &[
            "create",
            &env.vm,
            "--mount",
            &format!("{}:work:sanitize", project.display()),
        ],
        &[],
    );
    assert_success(&create, "create sanitized mount");
    fs::write(env.tmp.join(format!("fake/state.{}", env.vm)), "starting\n").unwrap();

    let start = env.run(&["start", &env.vm], &[]);
    assert_fail(&start, "start with an unexpected backend state");
    let error = String::from_utf8_lossy(&start.stderr);
    assert!(
        error.contains("unexpected backend state 'starting'"),
        "{error}"
    );
    let calls = env.calls_log();
    assert!(!calls.contains(&format!("set {} --cpu", env.vm)), "{calls}");
    assert!(
        !calls.lines().any(|line| line.starts_with("run ")),
        "{calls}"
    );
    assert!(!env.state_dir().join("sync").join(&env.vm).exists());
}

#[test]
fn missing_start_status_row_does_not_update_resources_or_launch() {
    let env = setup("start-missing-state");
    let create = env.run(&["create", &env.vm], &[]);
    assert_success(&create, "create");
    fs::remove_file(env.tmp.join("fake/names")).unwrap();

    let start = env.run(&["start", &env.vm], &[]);
    assert_fail(&start, "start with a missing backend status row");
    let error = String::from_utf8_lossy(&start.stderr);
    assert!(error.contains("status did not include this VM"), "{error}");
    let calls = env.calls_log();
    assert!(!calls.contains(&format!("set {} --cpu", env.vm)), "{calls}");
    assert!(
        !calls.lines().any(|line| line.starts_with("run ")),
        "{calls}"
    );
}

#[test]
fn failed_backend_stop_preserves_vm_metadata_and_pid() {
    let env = setup("stop-failure");
    create_and_start(&env);
    let conf = env.state_dir().join(format!("{}.conf", env.vm));
    let pid = env.state_dir().join(format!("{}.pid", env.vm));
    assert!(conf.is_file() && pid.is_file());
    let wrapper = failing_stop_wrapper(&env, "fail");

    let stop = env.run(
        &["stop", &env.vm],
        &[
            ("VMCRATE_TART_BIN", &wrapper),
            ("VMCRATE_STOP_TIMEOUT_SECONDS", "1"),
        ],
    );
    assert_fail(&stop, "backend stop failure");
    let error = String::from_utf8_lossy(&stop.stderr);
    assert!(error.contains("stop request failed"), "{error}");
    assert!(conf.is_file(), "VM metadata was removed after stop failure");
    assert!(pid.is_file(), "PID marker was removed after stop failure");
    assert_eq!(
        fs::read_to_string(env.tmp.join(format!("fake/state.{}", env.vm)))
            .unwrap()
            .trim(),
        "running"
    );
}

#[test]
fn stop_timeout_preserves_vm_metadata_and_pid() {
    let env = setup("stop-timeout");
    create_and_start(&env);
    let conf = env.state_dir().join(format!("{}.conf", env.vm));
    let pid = env.state_dir().join(format!("{}.pid", env.vm));
    let wrapper = failing_stop_wrapper(&env, "stuck");

    let stop = env.run(
        &["stop", &env.vm],
        &[
            ("VMCRATE_TART_BIN", &wrapper),
            ("VMCRATE_STOP_TIMEOUT_SECONDS", "1"),
        ],
    );
    assert_fail(&stop, "stop state timeout");
    let error = String::from_utf8_lossy(&stop.stderr);
    assert!(error.contains("timed out"), "{error}");
    assert!(error.contains("metadata and pid were retained"), "{error}");
    assert!(conf.is_file());
    assert!(pid.is_file());
}

#[test]
fn hung_backend_stop_is_killed_and_preserves_vm_metadata_and_pid() {
    let env = setup("stop-command-timeout");
    create_and_start(&env);
    let conf = env.state_dir().join(format!("{}.conf", env.vm));
    let pid = env.state_dir().join(format!("{}.pid", env.vm));
    let wrapper = failing_stop_wrapper(&env, "hang");

    let stop = env.run(
        &["stop", &env.vm],
        &[
            ("VMCRATE_TART_BIN", &wrapper),
            ("VMCRATE_STOP_TIMEOUT_SECONDS", "1"),
        ],
    );
    assert_fail(&stop, "hung backend stop command");
    let error = String::from_utf8_lossy(&stop.stderr);
    assert!(error.contains("tart stop timed out"), "{error}");
    assert!(error.contains("metadata and pid were retained"), "{error}");
    assert!(conf.is_file());
    assert!(pid.is_file());
}

#[test]
fn hung_status_query_is_killed_within_stop_deadline_and_preserves_state() {
    let env = setup("status-timeout");
    create_and_start(&env);
    let conf = env.state_dir().join(format!("{}.conf", env.vm));
    let pid = env.state_dir().join(format!("{}.pid", env.vm));
    let wrapper = failing_stop_wrapper(&env, "list-hang");

    let stop = env.run(
        &["stop", &env.vm],
        &[
            ("VMCRATE_TART_BIN", &wrapper),
            ("VMCRATE_STOP_TIMEOUT_SECONDS", "1"),
        ],
    );
    assert_fail(&stop, "hung backend status query");
    let error = String::from_utf8_lossy(&stop.stderr);
    assert!(
        error.contains("tart list status query timed out"),
        "{error}"
    );
    assert!(error.contains("metadata and pid were retained"), "{error}");
    assert!(conf.is_file());
    assert!(pid.is_file());
}

#[test]
fn malformed_status_output_is_not_treated_as_missing_or_stopped() {
    let env = setup("status-malformed");
    let create = env.run(&["create", &env.vm], &[]);
    assert_success(&create, "create");
    let pid = env.state_dir().join(format!("{}.pid", env.vm));
    fs::write(&pid, "12345\n").unwrap();
    let wrapper = failing_stop_wrapper(&env, "list-empty");

    let stop = env.run(
        &["stop", &env.vm],
        &[
            ("VMCRATE_TART_BIN", &wrapper),
            ("VMCRATE_STOP_TIMEOUT_SECONDS", "1"),
        ],
    );
    assert_fail(&stop, "malformed backend status output");
    let error = String::from_utf8_lossy(&stop.stderr);
    assert!(error.contains("empty status output"), "{error}");
    assert!(error.contains("metadata and pid were retained"), "{error}");
    assert!(env.state_dir().join(format!("{}.conf", env.vm)).is_file());
    assert!(pid.is_file());
}

fn rm_wrapper(env: &common::Env, mode: &str) -> String {
    let wrapper = env.tmp.join(format!("tart-rm-{mode}"));
    let script = match mode {
        "delete-hang" => format!(
            "#!/bin/bash\nif [ \"$1\" = delete ]; then exec sleep 5; fi\nexec {:?} \"$@\"\n",
            env.shim
        ),
        "verify-hang" => format!(
            "#!/bin/bash\nif [ \"$1\" = list ] && [ -f \"${{VMCRATE_FAKE_DIR}}/deleted\" ]; then exec sleep 5; fi\nif [ \"$1\" = delete ]; then touch \"${{VMCRATE_FAKE_DIR}}/deleted\"; fi\nexec {:?} \"$@\"\n",
            env.shim
        ),
        "delete-fail" => format!(
            "#!/bin/bash\nif [ \"$1\" = delete ]; then exit 23; fi\nexec {:?} \"$@\"\n",
            env.shim
        ),
        _ => unreachable!(),
    };
    fs::write(&wrapper, script).unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    wrapper.to_string_lossy().into_owned()
}

fn seed_rm_markers(
    env: &common::Env,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let create = env.run(&["create", &env.vm], &[]);
    assert_success(&create, "create before rm");
    let conf = env.state_dir().join(format!("{}.conf", env.vm));
    let mounts = env.state_dir().join(format!("{}.mounts", env.vm));
    let pid = env.state_dir().join(format!("{}.pid", env.vm));
    fs::write(&mounts, "sentinel mount metadata\n").unwrap();
    fs::write(&pid, "12345\n").unwrap();
    let known = env.state_dir().join("ssh_known_hosts");
    fs::write(&known, format!("{} ssh-ed25519 AAAATEST\n", env.vm)).unwrap();
    (conf, mounts, pid)
}

#[test]
fn rm_hung_delete_retains_all_vm_markers() {
    let env = setup("rm-delete-timeout");
    let (conf, mounts, pid) = seed_rm_markers(&env);
    let known = env.state_dir().join("ssh_known_hosts");
    let wrapper = rm_wrapper(&env, "delete-hang");
    let rm = env.run(
        &["rm", &env.vm, "--force"],
        &[
            ("VMCRATE_TART_BIN", &wrapper),
            ("VMCRATE_RM_TIMEOUT_SECONDS", "1"),
        ],
    );
    assert_fail(&rm, "hung delete");
    let error = String::from_utf8_lossy(&rm.stderr);
    assert!(
        error.contains("timed out") && error.contains("retained"),
        "{error}"
    );
    assert!(conf.is_file() && mounts.is_file() && pid.is_file() && known.is_file());
}

#[test]
fn rm_hung_final_query_retains_all_vm_markers() {
    let env = setup("rm-verify-timeout");
    let (conf, mounts, pid) = seed_rm_markers(&env);
    let known = env.state_dir().join("ssh_known_hosts");
    let wrapper = rm_wrapper(&env, "verify-hang");
    let rm = env.run(
        &["rm", &env.vm, "--force"],
        &[
            ("VMCRATE_TART_BIN", &wrapper),
            ("VMCRATE_RM_TIMEOUT_SECONDS", "1"),
        ],
    );
    assert_fail(&rm, "hung deletion verification");
    let error = String::from_utf8_lossy(&rm.stderr);
    assert!(
        error.contains("timed out") && error.contains("retained"),
        "{error}"
    );
    assert!(conf.is_file() && mounts.is_file() && pid.is_file() && known.is_file());
}

#[test]
fn rm_nonzero_delete_retains_all_vm_markers() {
    let env = setup("rm-delete-failure");
    let (conf, mounts, pid) = seed_rm_markers(&env);
    let known = env.state_dir().join("ssh_known_hosts");
    let wrapper = rm_wrapper(&env, "delete-fail");
    let rm = env.run(
        &["rm", &env.vm, "--force"],
        &[
            ("VMCRATE_TART_BIN", &wrapper),
            ("VMCRATE_RM_TIMEOUT_SECONDS", "1"),
        ],
    );
    assert_fail(&rm, "nonzero delete");
    assert!(conf.is_file() && mounts.is_file() && pid.is_file() && known.is_file());
}

#[test]
fn rm_cleans_metadata_when_checked_backend_status_proves_vm_absent() {
    let env = setup("rm-already-absent");
    let (conf, mounts, pid) = seed_rm_markers(&env);
    fs::remove_file(env.tmp.join(format!("fake/state.{}", env.vm))).ok();
    fs::write(env.tmp.join("fake/names"), "").unwrap();
    let rm = env.run(&["rm", &env.vm, "--force"], &[]);
    assert_success(&rm, "idempotent rm of absent backend VM");
    assert!(!conf.exists() && !mounts.exists() && !pid.exists());
}

#[test]
fn hung_start_preflight_is_bounded_before_resource_mutation() {
    let env = setup("start-query-timeout");
    let create = env.run(&["create", &env.vm], &[]);
    assert_success(&create, "create");
    let wrapper = failing_stop_wrapper(&env, "list-hang");
    let start = env.run(
        &["start", &env.vm],
        &[
            ("VMCRATE_TART_BIN", &wrapper),
            ("VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS", "1"),
        ],
    );
    assert_fail(&start, "hung start status query");
    let error = String::from_utf8_lossy(&start.stderr);
    assert!(error.contains("timed out"), "{error}");
    assert!(!env.calls_log().contains(&format!("set {} --cpu", env.vm)));
}
