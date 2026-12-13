// Store concurrency tests use Unix shell shims and process behavior.
//! Concurrent secret-store access and locking integration tests.
#![cfg(unix)]

mod common;

use common::setup;
use std::io::Write;
use std::process::{Child, Command, Stdio};

#[test]
fn provider_error_echoes_never_reach_cli_or_audit_logs() {
    let env = setup("oauth-provider-error-redaction");
    assert!(env.run(&["create", env.vm.as_str()], &[]).status.success());
    assert!(env.run(&["start", env.vm.as_str()], &[]).status.success());
    let token_dir = env.state_dir().join("oauth").join(&env.vm);
    std::fs::create_dir_all(&token_dir).unwrap();
    std::fs::write(
        token_dir.join("testidp.json"),
        r#"{"access_token":"expired","refresh_token":"refresh_sentinel","scopes":"repo","obtained_at":1,"expires_at":2}"#,
    )
    .unwrap();
    let out = env.run(
        &["oauth", env.vm.as_str(), "push", "testidp"],
        &[
            ("VMCRATE_OAUTH_TESTIDP_CLIENT_ID", "cid"),
            ("VMCRATE_OAUTH_TESTIDP_CLIENT_SECRET", "client_secret_sentinel"),
            ("VMCRATE_OAUTH_TESTIDP_AUTH_URL", "https://idp.test/authorize"),
            ("VMCRATE_OAUTH_TESTIDP_TOKEN_URL", "https://idp.test/token"),
            (
                "FAKE_CURL_BODY",
                r#"{"error":"client_secret_sentinel","error_description":"refresh_sentinel client_secret_sentinel"}"#,
            ),
        ],
    );
    assert!(!out.status.success());
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!output.contains("client_secret_sentinel"), "{output}");
    assert!(!output.contains("refresh_sentinel"), "{output}");
    let audit = std::fs::read_to_string(env.state_dir().join("logs/audit.log")).unwrap_or_default();
    assert!(!audit.contains("client_secret_sentinel"), "{audit}");
    assert!(!audit.contains("refresh_sentinel"), "{audit}");
    env.kill_runners();
}

fn secret_writer(env: &common::Env, value: &str) -> Child {
    let state = env.state_dir();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmcrate"));
    command
        .args(["secret", env.vm.as_str(), "set", "SHARED"])
        .env("HOME", env.tmp.join("home"))
        .env("VMCRATE_STATE_DIR", &state)
        .env("VMCRATE_BACKEND", "tart")
        .env("VMCRATE_LOCALE", "en")
        .env("VMCRATE_TART_BIN", &env.shim)
        .env("VMCRATE_FAKE_DIR", env.tmp.join("fake"))
        .env(
            "PATH",
            format!(
                "{}:{}",
                env.tmp.join("fakebin").display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("start concurrent secret writer");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(value.as_bytes())
        .unwrap();
    child
}

#[test]
fn concurrent_secret_replacements_leave_one_complete_value() {
    let env = setup("secret-store-concurrency");
    let create = env.run(&["create", env.vm.as_str()], &[]);
    assert!(create.status.success(), "{create:?}");

    for iteration in 0..4 {
        let first_value = format!("left-{iteration}-{}", "a".repeat(512 * 1024));
        let second_value = format!("right-{iteration}-{}", "b".repeat(512 * 1024));
        let mut first = secret_writer(&env, &first_value);
        let mut second = secret_writer(&env, &second_value);
        let first_status = first.wait().expect("wait for first writer");
        let second_status = second.wait().expect("wait for second writer");
        assert!(
            first_status.success(),
            "first writer failed: {first_status}"
        );
        assert!(
            second_status.success(),
            "second writer failed: {second_status}"
        );

        let path = env.state_dir().join("secrets").join(&env.vm).join("SHARED");
        let stored = std::fs::read_to_string(path).expect("read resulting secret");
        assert!(stored == first_value || stored == second_value);
    }
    env.kill_runners();
}
