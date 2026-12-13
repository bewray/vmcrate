// Network policy integration tests use Unix file modes and sockets.
//! Network policy parsing and enforcement tests.
#![cfg(unix)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
// The source module is compiled directly here; its structured-event hook is a
// no-op because this crate has no operator-plane logging.
mod logging {
    pub fn event(_kind: &str, _subject: &str, _fields: &[(&str, &str)]) {}
}

// The source module is compiled directly here; its hardened atomic writer is
// provided by the library crate in the real build.
mod fsx {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    pub fn write_bytes_atomic(path: &Path, content: &[u8], mode: u32) -> anyhow::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    }
}

#[path = "../src/network_policy.rs"]
mod network_policy;
use network_policy::{PolicyState, canonical_hostname, is_public_ip};

#[test]
fn grants_are_exact_and_expire_by_authority() {
    let policy = PolicyState::memory();
    let grant = policy
        .grant("web-1".into(), "Example.COM", 443, Duration::from_secs(30))
        .unwrap();
    assert_eq!(grant.hostname, "example.com");
    assert!(policy.authorize("web-1", "example.com", 443).is_ok());
    assert!(policy.authorize("web-1", "sub.example.com", 443).is_err());
    assert!(policy.authorize("web-1", "example.com", 80).is_err());
    assert!(policy.revoke("web-1").unwrap().is_some());
    assert!(policy.authorize("web-1", "example.com", 443).is_err());
}

/// C3 wall-clock expiry teardown: `revoke_all` removes every grant at once
/// and persists the emptied store, so a reload sees no egress either.
#[test]
fn revoke_all_clears_every_grant_and_persists_the_empty_store() {
    let dir = std::env::temp_dir().join(format!("vmcrate-revoke-all-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("policy.json");
    let policy = PolicyState::open(path.clone()).unwrap();
    policy
        .grant("web-1".into(), "example.com", 443, Duration::from_secs(60))
        .unwrap();
    policy
        .grant(
            "api-1".into(),
            "api.openai.com",
            443,
            Duration::from_secs(60),
        )
        .unwrap();

    let removed = policy.revoke_all().unwrap();
    let mut hosts: Vec<&str> = removed.iter().map(|g| g.hostname.as_str()).collect();
    hosts.sort_unstable();
    assert_eq!(hosts, vec!["api.openai.com", "example.com"]);
    assert!(
        policy.authorize_destination("example.com", 443).is_err(),
        "no destination may stay authorized after revoke_all"
    );
    assert!(policy.authorize_destination("api.openai.com", 443).is_err());

    // the emptied store is persisted: a fresh load sees no grants
    let reloaded = PolicyState::open(path).unwrap();
    assert!(reloaded.authorize_destination("example.com", 443).is_err());
    assert!(reloaded.revoke_all().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn hostname_rules_reject_wildcards_and_ip_literals() {
    for bad in [
        "*.example.com",
        "127.0.0.1",
        "::1",
        "a..b",
        "-bad.example",
        "example.com.",
        "bad name",
    ] {
        assert!(canonical_hostname(bad).is_err(), "accepted {bad}");
    }
    assert_eq!(canonical_hostname("OpenAI.com").unwrap(), "openai.com");
}

#[test]
fn private_and_special_addresses_are_denied() {
    for ip in [
        "0.0.0.0",
        "10.1.2.3",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "192.0.2.1",
        "198.18.0.1",
        "224.0.0.1",
    ] {
        assert!(
            !is_public_ip(ip.parse::<IpAddr>().unwrap()),
            "accepted {ip}"
        );
    }
    assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!is_public_ip(IpAddr::V6(
        Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()
    )));
    assert!(is_public_ip("8.8.8.8".parse().unwrap()));
}

#[test]
fn persisted_grants_use_private_state_file() {
    let dir = std::env::temp_dir().join(format!("vmcrate-policy-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("policy.json");
    let policy = PolicyState::open(path.clone()).unwrap();
    policy
        .grant("docs".into(), "docs.rs", 443, Duration::from_secs(60))
        .unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn grant_revoked_while_dns_worker_runs_is_rechecked_before_connect() {
    use std::net::SocketAddr;
    use std::sync::{Arc, Barrier};
    let policy = PolicyState::memory();
    policy
        .grant("race".into(), "example.org", 443, Duration::from_secs(60))
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let worker_policy = policy.clone();
    let worker_barrier = barrier.clone();
    let worker = std::thread::spawn(move || {
        worker_policy.resolve_granted_with(
            "example.org",
            443,
            Duration::from_secs(3),
            move |_, _| {
                worker_barrier.wait();
                worker_barrier.wait();
                Ok(vec!["8.8.8.8:443".parse::<SocketAddr>().unwrap()])
            },
        )
    });
    barrier.wait();
    policy.revoke("race").unwrap();
    barrier.wait();
    assert!(worker.join().unwrap().is_err());
}

fn binding_policy_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vmcrate-binding-policy-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_policy(path: &std::path::Path, document: serde_json::Value) {
    std::fs::write(path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
}

#[test]
fn secret_bindings_parse_and_match_destination_exactly() {
    let dir = binding_policy_dir("match");
    let path = dir.join("policy.json");
    write_policy(
        &path,
        serde_json::json!({
            "schema": 1,
            "grants": {},
            "secret_bindings": [
                {
                    "host_pattern": "api.openai.com",
                    "port": 443,
                    "path_prefix": "/v1/",
                    "method": "POST",
                    "secret_ref": "env:OPENAI_KEY"
                }
            ],
        }),
    );
    let policy = PolicyState::open(path).unwrap();
    let binding = policy
        .secret_binding_for("api.openai.com", 443, "POST", "/v1/responses")
        .expect("destination must match the binding");
    assert_eq!(binding.secret_ref, "env:OPENAI_KEY");
    assert_eq!(binding.host_pattern, "api.openai.com");
    assert_eq!(binding.port, 443);
    assert_eq!(binding.method, "POST");
    assert_eq!(binding.path_prefix, "/v1/");
    // the host, never the guest, picks the binding: near-misses never match
    assert!(
        policy
            .secret_binding_for("api.openai.com", 443, "GET", "/v1/responses")
            .is_none()
    );
    assert!(
        policy
            .secret_binding_for("api.openai.com", 443, "POST", "/v1/models")
            .is_some()
    );
    assert!(
        policy
            .secret_binding_for("api.openai.com", 443, "POST", "/other/responses")
            .is_none()
    );
    assert!(
        policy
            .secret_binding_for("evil.example", 443, "POST", "/v1/responses")
            .is_none()
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn old_policy_files_without_secret_bindings_stay_readable() {
    let dir = binding_policy_dir("absent");
    let path = dir.join("policy.json");
    write_policy(&path, serde_json::json!({"schema": 1, "grants": {}}));
    let policy = PolicyState::open(path).unwrap();
    assert!(
        policy
            .secret_binding_for("api.openai.com", 443, "POST", "/v1/responses")
            .is_none(),
        "absent bindings must mean none"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn invalid_secret_bindings_fail_closed_at_load() {
    let base = serde_json::json!({
        "host_pattern": "api.openai.com",
        "port": 443,
        "path_prefix": "/v1/",
        "method": "POST",
        "secret_ref": "env:OPENAI_KEY"
    });
    let mut cases = Vec::new();
    let mut wildcard = base.clone();
    wildcard["host_pattern"] = serde_json::json!("*.openai.com");
    cases.push(("wildcard host", wildcard));
    let mut ip_host = base.clone();
    ip_host["host_pattern"] = serde_json::json!("127.0.0.1");
    cases.push(("ip host", ip_host));
    let mut lowercase_method = base.clone();
    lowercase_method["method"] = serde_json::json!("post");
    cases.push(("lowercase method", lowercase_method));
    let mut zero_port = base.clone();
    zero_port["port"] = serde_json::json!(0);
    cases.push(("zero port", zero_port));
    let mut unknown_scheme = base.clone();
    unknown_scheme["secret_ref"] = serde_json::json!("vault:openai");
    cases.push(("unknown scheme", unknown_scheme));
    let mut relative_prefix = base.clone();
    relative_prefix["path_prefix"] = serde_json::json!("v1/");
    cases.push(("relative path prefix", relative_prefix));
    let mut empty_ref = base.clone();
    empty_ref["secret_ref"] = serde_json::json!("env:");
    cases.push(("empty reference", empty_ref));
    let mut missing_field = base;
    missing_field["method"] = serde_json::Value::Null;
    cases.push(("missing method", missing_field));

    for (tag, binding) in cases {
        let dir = binding_policy_dir("invalid");
        let path = dir.join("policy.json");
        write_policy(
            &path,
            serde_json::json!({"schema": 1, "grants": {}, "secret_bindings": [binding]}),
        );
        assert!(
            PolicyState::open(path.clone()).is_err(),
            "policy with {tag} must be refused"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
