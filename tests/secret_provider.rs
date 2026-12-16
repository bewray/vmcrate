// Secret provider tests create Unix executable shims and inspect file modes.
//! Secret-provider resolution and keychain shim tests.
#![cfg(unix)]

// Compile the low-level module in isolation so its platform seam can be
// exercised on every test host without touching the real Keychain.
mod secrets {
    use std::borrow::Cow;
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    static REGISTRY: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

    pub fn register(value: &str) {
        if value.is_empty() {
            return;
        }
        if let Ok(mut set) = REGISTRY.lock() {
            set.insert(value.to_string());
        }
    }

    pub fn redact(text: &str) -> Cow<'_, str> {
        let Ok(set) = REGISTRY.lock() else {
            return Cow::Borrowed(text);
        };
        let mut values: Vec<&String> = set.iter().collect();
        values.sort_by_key(|value| std::cmp::Reverse(value.len()));
        let mut out: Option<String> = None;
        for value in values {
            let haystack = out.as_deref().unwrap_or(text);
            if haystack.contains(value.as_str()) {
                out = Some(haystack.replace(value.as_str(), "***"));
            }
        }
        match out {
            Some(s) => Cow::Owned(s),
            None => Cow::Borrowed(text),
        }
    }
}
#[path = "../src/os_entropy.rs"]
mod os_entropy;
#[path = "../src/secret_provider.rs"]
mod secret_provider;
#[path = "../src/testutil.rs"]
mod testutil;

use secret_provider::{SecretRef, resolve_keychain};
use std::os::unix::fs::PermissionsExt;

#[test]
fn keychain_cli_uses_argv_and_rereads_on_each_resolve() {
    let dir = testutil::TempDir::new(&std::env::temp_dir(), "keychain-shim");
    let state = dir.join("state");
    let shim = dir.join("security");
    std::fs::write(&state, "first").unwrap();
    std::fs::write(&shim, format!(
        "#!/bin/sh\n[ \"$1\" = find-generic-password ] && [ \"$2\" = -w ] && [ \"$3\" = -s ] && [ \"$4\" = svc ] && [ \"$5\" = -a ] && [ \"$6\" = acct ] || exit 9\ncat {:?}\nprintf '\\n'\n", state
    )).unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700)).unwrap();
    let reference = SecretRef::parse("keychain:svc:acct").unwrap();
    let first = resolve_keychain(&reference, true, shim.to_str().unwrap()).unwrap();
    assert_eq!(first.as_utf8(), Some("first"));
    std::fs::write(&state, "rotated").unwrap();
    let second = resolve_keychain(&reference, true, shim.to_str().unwrap()).unwrap();
    assert_eq!(second.as_utf8(), Some("rotated"));
}

#[test]
fn keychain_rejects_bad_refs_and_non_macos_hosts_before_spawning() {
    for value in ["svc:acct'", "svc:ac\nct", "bad/service:acct", "svc:"] {
        let reference = SecretRef::parse(&format!("keychain:{value}")).unwrap();
        assert!(resolve_keychain(&reference, true, "/no/such/security").is_err());
    }
    let reference = SecretRef::parse("keychain:svc:acct").unwrap();
    let error = resolve_keychain(&reference, false, "/no/such/security").unwrap_err();
    assert!(error.to_string().contains("keychain: refs require macOS"));
}

#[test]
fn keychain_maps_not_found_without_echoing_secret_output() {
    let dir = testutil::TempDir::new(&std::env::temp_dir(), "keychain-not-found");
    let shim = dir.join("security");
    std::fs::write(
        &shim,
        "#!/bin/sh\necho 'security: item could not be found' >&2\necho secret-on-stdout\nexit 44\n",
    )
    .unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700)).unwrap();
    let reference = SecretRef::parse("keychain:svc:acct").unwrap();
    let error = resolve_keychain(&reference, true, shim.to_str().unwrap()).unwrap_err();
    assert_eq!(error.to_string(), "secret not found in keychain");
    assert!(!format!("{error:#}").contains("secret-on-stdout"));
}
