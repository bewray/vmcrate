use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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
