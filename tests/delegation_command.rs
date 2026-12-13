//! CLI integration tests for delegated VM commands.
#![cfg(unix)]

mod common;
use common::{assert_fail, assert_success, setup};
use std::fs;

fn base(env: &common::Env) -> [(&'static str, &'static str); 2] {
    // The binary path lives under the per-test temp directory, so leak the
    // owned string for this test process's short lifetime.
    let path: &'static str = Box::leak(
        env.micro_shim
            .to_string_lossy()
            .into_owned()
            .into_boxed_str(),
    );
    [("VMCRATE_BACKEND", "micro"), ("VMCRATE_MICRO_BIN", path)]
}

fn prepare_owner(env: &common::Env, vars: &[(&str, &str)]) {
    let image = env.tmp.join("owner-image");
    fs::create_dir_all(&image).unwrap();
    fs::write(image.join("vmlinux"), b"VMLINUX").unwrap();
    fs::write(image.join("rootfs.ext4"), b"ROOTFS").unwrap();
    let create = env.run(
        &[
            "create",
            &env.vm,
            "--os",
            "linux",
            "--image",
            image.to_str().unwrap(),
        ],
        vars,
    );
    assert_success(&create, "create delegation owner");
    let path = env.state_dir().join(format!("{}.conf", env.vm));
    let mut conf = fs::read_to_string(&path).unwrap();
    conf.push_str("RUN_ID=run-owner-1\n");
    fs::write(path, conf).unwrap();
}

fn write_policy(env: &common::Env, allow: bool) {
    let path = env.tmp.join("home/.config/vmcrate/delegation.toml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let digest = format!("sha256:{}", "a".repeat(64));
    let allowlist = if allow {
        format!("[\"{digest}\"]")
    } else {
        "[]".into()
    };
    fs::write(path, format!("max_concurrent_micro=4\nmax_cpu=4\nmax_memory_mb=2048\nwall_clock_budget_secs=120\nimage_allowlist={allowlist}\n")).unwrap();
}

fn delegate_args(env: &common::Env) -> [&str; 12] {
    [
        "delegate",
        &env.vm,
        "--digest",
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--cmd",
        "echo delegated",
        "--cpu",
        "2",
        "--memory",
        "512",
        "--idem",
        "idem-1",
    ]
}

#[test]
fn delegation_policy_rejects_unallowlisted_digest_before_spawn() {
    let env = setup("delegate-denied");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    write_policy(&env, false);
    let result = env.run(&delegate_args(&env), &vars);
    assert_fail(&result, "unallowlisted delegation digest");
    assert!(String::from_utf8_lossy(&result.stderr).contains("not allowlisted"));
    assert!(!env.micro_calls_log().contains("spawn"));
}

#[test]
fn delegation_journal_is_idempotent_and_owner_stop_stops_micro() {
    let env = setup("delegate-valid");
    let vars = base(&env);
    prepare_owner(&env, &vars);
    write_policy(&env, true);
    let args = delegate_args(&env);
    let first = env.run(&args, &vars);
    assert_success(&first, "delegation spawn");
    let out = String::from_utf8_lossy(&first.stdout);
    assert!(
        out.contains("lease:") && out.contains("guest socket:"),
        "{out}"
    );
    let spec: serde_json::Value =
        serde_json::from_slice(&fs::read(env.tmp.join("fake/spawn-spec.json")).unwrap()).unwrap();
    assert_eq!(spec["name"], "micro-idem-1");
    assert_eq!(spec["delegation"]["owner_run_id"], "run-owner-1");
    assert_eq!(spec["delegation"]["cmd"][0], "echo delegated");
    let calls_before = env
        .micro_calls_log()
        .lines()
        .filter(|l| l == &"spawn")
        .count();
    let again = env.run(&args, &vars);
    assert_success(&again, "idempotent delegation");
    assert_eq!(out, String::from_utf8_lossy(&again.stdout));
    assert_eq!(
        calls_before,
        env.micro_calls_log()
            .lines()
            .filter(|l| l == &"spawn")
            .count()
    );
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(env.state_dir().join("delegation-journal.json")).unwrap())
            .unwrap();
    assert!(journal.get("idem-1").is_some());
    let stop = env.run(&["stop", &env.vm], &vars);
    assert_success(&stop, "owner stop");
    assert!(
        env.micro_calls_log()
            .lines()
            .any(|l| l == "stop --name micro-idem-1")
    );
}
