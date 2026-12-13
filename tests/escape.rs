// Escape integration tests use Unix shell shims.
#![cfg(unix)]

//! Penetration / sandbox-escape regression suite.
//!
//! These tests attack the CLI boundary with the inputs a hostile guest or a
//! user steering the tool could supply: traversing VM names, newline injection
//! into `.conf`, mount aliases that climb out of their root, and guest-supplied
//! paths that must never be resolved on the host.

mod common;

use common::{assert_fail, setup};
use std::fs;

/// A VM name is interpolated into host paths and guest shell snippets; every
/// traversal or metacharacter must fail before anything is created.
#[test]
fn vm_names_cannot_traverse_the_host_filesystem() {
    let env = setup("escape-name");
    for name in [
        "../../etc/passwd",
        "/etc/passwd",
        "a/b",
        "a b",
        "x;rm",
        "x$(id)",
    ] {
        let out = env.run(&["info", name], &[]);
        assert_fail(&out, &format!("info {name}"));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("VM name"),
            "{name}: expected a VM-name rejection, got: {err}"
        );
    }
    // Nothing was written under a traversed path.
    assert!(!env.tmp.join("etc").exists());
    env.kill_runners();
}

/// `.conf` values are single-line `KEY=value` entries; a newline in `--user`
/// must not inject a second key.
#[test]
fn conf_values_cannot_inject_new_lines() {
    let env = setup("escape-conf");
    let out = env.run(&["create", env.vm.as_str(), "--user", "a\nB=injected"], &[]);
    assert_fail(&out, "newline in --user");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("SSH user"),
        "expected an SSH-user rejection, got: {err}"
    );
    let conf = env.state_dir().join(format!("{}.conf", env.vm));
    if let Ok(text) = fs::read_to_string(&conf) {
        assert!(!text.contains("B=injected"), "{text}");
    }
    env.kill_runners();
}

/// A mount alias is used as a guest directory name; traversal must be
/// rejected and never reach the mounts file.
#[test]
fn mount_aliases_cannot_traverse() {
    let env = setup("escape-alias");
    env.run(&["create", env.vm.as_str()], &[]);
    let project = env.project("proj", &[("work/keep.txt", "x\n")]);
    let out = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            project.to_str().unwrap(),
            "../../evil",
        ],
        &[],
    );
    assert_fail(&out, "traversal mount alias");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap_or_default();
    assert!(!mounts.contains("../../evil"), "{mounts}");
    env.kill_runners();
}

/// A `VM:path` source is a guest path. A missing VM must fail without ever
/// touching the host file the path resembles.
#[test]
fn guest_paths_are_not_resolved_on_the_host() {
    let env = setup("escape-cp");
    let destination = env.tmp.join("exfiltrated");
    let out = env.run(
        &[
            "cp",
            "no-such-vm:/../../etc/passwd",
            destination.to_str().unwrap(),
        ],
        &[],
    );
    assert_fail(&out, "copy from a missing VM");
    assert!(
        !destination.exists(),
        "a guest path leaked into {}",
        destination.display()
    );
    env.kill_runners();
}
