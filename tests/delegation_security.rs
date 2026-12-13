//! Security regression tests for delegated VM operations.
#![cfg(unix)]

mod common;

use common::{assert_fail, assert_success, out_str, setup};
use serde_json::Value;
use std::fs;

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn vars(env: &common::Env) -> [(&'static str, &'static str); 2] {
    let path: &'static str = Box::leak(
        env.micro_shim
            .to_string_lossy()
            .into_owned()
            .into_boxed_str(),
    );
    [("VMCRATE_BACKEND", "micro"), ("VMCRATE_MICRO_BIN", path)]
}

fn owner(env: &common::Env, name: &str, run_id: &str, vars: &[(&str, &str)]) {
    let image = env.tmp.join(format!("{name}-image"));
    fs::create_dir_all(&image).unwrap();
    fs::write(image.join("vmlinux"), b"VMLINUX").unwrap();
    fs::write(image.join("rootfs.ext4"), b"ROOTFS").unwrap();
    let made = env.run(
        &[
            "create",
            name,
            "--os",
            "linux",
            "--image",
            image.to_str().unwrap(),
        ],
        vars,
    );
    assert_success(&made, "create delegation owner");
    let path = env.state_dir().join(format!("{name}.conf"));
    let mut conf = fs::read_to_string(&path).unwrap();
    conf.push_str(&format!("RUN_ID={run_id}\n"));
    fs::write(path, conf).unwrap();
}

fn policy(env: &common::Env, max_cpu: u32, max_memory: u32) {
    let path = env.tmp.join("home/.config/vmcrate/delegation.toml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("max_concurrent_micro=8\nmax_cpu={max_cpu}\nmax_memory_mb={max_memory}\nwall_clock_budget_secs=120\nimage_allowlist=[\"{DIGEST}\"]\n")).unwrap();
}

fn delegate(
    env: &common::Env,
    vm: &str,
    digest: &str,
    cpu: &str,
    memory: &str,
    idem: &str,
    vars: &[(&str, &str)],
) -> std::process::Output {
    env.run(
        &[
            "delegate",
            vm,
            "--digest",
            digest,
            "--cmd",
            "echo delegated",
            "--cpu",
            cpu,
            "--memory",
            memory,
            "--idem",
            idem,
        ],
        vars,
    )
}

fn journal(env: &common::Env) -> Value {
    serde_json::from_slice(&fs::read(env.state_dir().join("delegation-journal.json")).unwrap())
        .unwrap()
}

#[test]
fn forged_request_channel_rejects_invalid_idempotency_keys_before_journaling() {
    let env = setup("delegation-forged-channel");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    for (i, key) in ["../../escape", "clé", &"x".repeat(65)].iter().enumerate() {
        let out = delegate(&env, &env.vm, DIGEST, "2", "512", key, &v);
        assert_fail(&out, "invalid idempotency key");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("delegation ID is invalid"),
            "{}",
            out_str(&out)
        );
        assert!(
            !env.tmp.join("fake/vmicro-calls.log").exists() || env.micro_calls_log().is_empty()
        );
        assert!(
            !env.state_dir().join("delegation-journal.json").exists(),
            "invalid case {i} wrote a journal"
        );
    }
}

#[test]
fn foreign_digest_and_prefix_tricks_reject_before_spawn() {
    let env = setup("delegation-foreign-digest");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    for digest in [
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "sha256:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "sha256:aaaa",
        "sha256:",
    ] {
        let out = delegate(&env, &env.vm, digest, "2", "512", "digest-key", &v);
        assert_fail(&out, "foreign or malformed digest");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("delegation image digest"),
            "{}",
            out_str(&out)
        );
    }
    assert!(env.micro_calls_log().is_empty());
    assert!(!env.state_dir().join("delegation-journal.json").exists());
}

#[test]
fn quota_exhaustion_rejects_over_caps_and_allows_cpu_boundary() {
    let env = setup("delegation-quota");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    for (cpu, memory, expected) in [
        ("5", "512", "delegation CPU request exceeds policy"),
        ("2", "2049", "delegation memory request exceeds policy"),
    ] {
        let out = delegate(&env, &env.vm, DIGEST, cpu, memory, "over-cap", &v);
        assert_fail(&out, "quota policy");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expected),
            "{}",
            out_str(&out)
        );
    }
    assert!(env.micro_calls_log().is_empty());
    let boundary = delegate(&env, &env.vm, DIGEST, "4", "2048", "boundary", &v);
    assert_success(&boundary, "cpu and memory policy boundary");
    assert!(env.micro_calls_log().contains("spawn"));
}

#[test]
fn lease_replay_across_owners_returns_recorded_owner_without_spawning_for_second_owner() {
    let env = setup("delegation-owner-replay");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    owner(&env, "sandbox-owner-b-vm", "owner-b", &v);
    policy(&env, 4, 2048);
    let first = delegate(&env, &env.vm, DIGEST, "2", "512", "shared-key", &v);
    assert_success(&first, "first owner delegation");
    let second = delegate(
        &env,
        "sandbox-owner-b-vm",
        DIGEST,
        "2",
        "512",
        "shared-key",
        &v,
    );
    assert_success(&second, "replayed owner delegation");
    assert!(String::from_utf8_lossy(&second.stdout).contains("\"owner_run_id\":\"owner-a\""));
    assert_eq!(
        env.micro_calls_log()
            .lines()
            .filter(|line| line.starts_with("spawn"))
            .count(),
        1
    );
    assert_eq!(
        journal(&env)["shared-key"]["lease"]["owner_run_id"],
        "owner-a"
    );
}

#[test]
fn owner_scoped_stop_isolation_stops_only_the_requested_owner_instance() {
    let env = setup("delegation-stop-isolation");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    owner(&env, "sandbox-owner-b-vm", "owner-b", &v);
    policy(&env, 4, 2048);
    for (vm, key) in [(&env.vm[..], "lease-a"), ("sandbox-owner-b-vm", "lease-b")] {
        let out = delegate(&env, vm, DIGEST, "2", "512", key, &v);
        assert_success(&out, "create owned lease");
    }
    let stopped = env.run(&["stop", &env.vm], &v);
    assert_success(&stopped, "stop owner A");
    let calls = env.micro_calls_log();
    assert!(calls.contains("stop --name micro-lease-a"));
    assert!(!calls.contains("stop --name micro-lease-b"));
}

#[test]
fn revoked_lease_reuse_does_not_resurrect_instance() {
    let env = setup("delegation-revoked-replay");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let first = delegate(&env, &env.vm, DIGEST, "2", "512", "revoked-key", &v);
    assert_success(&first, "create lease");
    let path = env.state_dir().join("delegation-journal.json");
    let mut data = journal(&env);
    data["revoked-key"]["lease"]["revoked"] = Value::Bool(true);
    fs::write(path, serde_json::to_vec(&data).unwrap()).unwrap();
    let stopped = env.run(&["stop", &env.vm], &v);
    assert_success(&stopped, "stop instance before revoked replay");
    let calls_before = env
        .micro_calls_log()
        .lines()
        .filter(|line| line.starts_with("spawn"))
        .count();
    let replay = delegate(&env, &env.vm, DIGEST, "2", "512", "revoked-key", &v);
    assert_success(&replay, "revoked lease replay");
    assert!(String::from_utf8_lossy(&replay.stdout).contains("\"revoked\":true"));
    assert_eq!(
        env.micro_calls_log()
            .lines()
            .filter(|line| line.starts_with("spawn"))
            .count(),
        calls_before
    );
}

#[test]
fn teardown_on_session_end_stops_owned_delegated_instances_and_keeps_lease_record() {
    let env = setup("delegation-teardown");
    let v = vars(&env);
    owner(&env, &env.vm, "owner-a", &v);
    policy(&env, 4, 2048);
    let out = delegate(&env, &env.vm, DIGEST, "2", "512", "teardown-key", &v);
    assert_success(&out, "create delegated instance");
    let stopped = env.run(&["stop", &env.vm], &v);
    assert_success(&stopped, "stop owner session");
    assert!(
        env.micro_calls_log()
            .contains("stop --name micro-teardown-key")
    );
    let lease = &journal(&env)["teardown-key"]["lease"];
    assert_eq!(lease["owner_run_id"], "owner-a");
    assert_eq!(lease["revoked"], false);
}
