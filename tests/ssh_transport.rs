// SSH transport tests use Unix shell shims and file-mode checks.
#![cfg(unix)]

//! Focused tests for OpenSSH's remote-command and managed-control boundaries:
//! the BatchMode exec contract and the password-carrying flows (native
//! askpass carrier and the legacy expect carrier selected behind it).

mod common;

use common::setup;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn install_ssh_recorder(env: &common::Env) {
    let ssh = env.tmp.join("fakebin/ssh");
    fs::write(
        &ssh,
        "#!/bin/sh\nprintf '%s\\000' \"$@\" > \"$VMCRATE_FAKE_DIR/ssh.argv\"\nexit \"${FAKE_SSH_EXIT:-0}\"\n",
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Recorder for the password-carrying flows: exact argv, the askpass
/// environment hand-off, and the stdin fed to ssh. `VMCRATE_EXPECT_BIN` is
/// empty in these tests, so vmcrate must take the native carrier even though
/// the fake `expect` stays on PATH.
fn install_native_ssh_recorder(env: &common::Env) {
    let ssh = env.tmp.join("fakebin/ssh");
    fs::write(
        &ssh,
        "#!/bin/bash\nF=\"${VMCRATE_FAKE_DIR:?}\"\nprintf 'ssh %s\\n' \"$*\" >> \"$F/ssh.log\"\nprintf '%s\\000' \"$@\" > \"$F/ssh.argv\"\n[ -n \"${SSH_ASKPASS:-}\" ] && printf '%s' \"$SSH_ASKPASS\" > \"$F/askpass.path\"\n[ -n \"${SSH_ASKPASS_REQUIRE:-}\" ] && printf '%s' \"$SSH_ASKPASS_REQUIRE\" > \"$F/askpass.require\"\nif [ -n \"${VMCRATE_SSH_PASS+x}\" ]; then printf '%s' \"$VMCRATE_SSH_PASS\" > \"$F/askpass.pass\"; else rm -f \"$F/askpass.pass\"; fi\nif [ -n \"${VMCRATE_EXPECT_PASS+x}\" ]; then printf '%s' \"$VMCRATE_EXPECT_PASS\" > \"$F/legacy.expect.pass\"; fi\ncat > \"$F/stdin.dump\" 2>/dev/null\n[ -n \"${FAKE_SSH_STDERR:-}\" ] && printf '%s\\n' \"$FAKE_SSH_STDERR\" >&2\nexit \"${FAKE_SSH_EXIT:-0}\"\n",
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
}

fn argv_args(env: &common::Env) -> Vec<String> {
    let raw = fs::read(env.tmp.join("fake/ssh.argv")).unwrap();
    raw.split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8(part.to_vec()).unwrap())
        .collect()
}

#[test]
fn exec_sends_one_posix_quoted_remote_command_and_control_ssh_ignores_user_config() {
    let env = setup("ssh-transport");
    install_ssh_recorder(&env);
    env.run(&["init"], &[]);
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);

    let exec_args = vec![
        "exec",
        env.vm.as_str(),
        "printf",
        "%s\\000",
        "space arg",
        "/tmp/path with space/line\nbreak/'quote",
        "single'quote",
        "double\"quote",
        "$HOME",
        "back\\slash",
        "line\nbreak",
        "Привет",
        "",
        "-leading-option",
    ];
    let result = env.run(&exec_args, &[("FAKE_SSH_EXIT", "0")]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );

    let raw = fs::read(env.tmp.join("fake/ssh.argv")).unwrap();
    let args: Vec<String> = raw
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8(part.to_vec()).unwrap())
        .collect();
    let target = args
        .iter()
        .position(|arg| arg == "admin@192.168.64.2")
        .unwrap();
    let remote = args.last().unwrap();
    assert_eq!(
        args[target + 1..].len(),
        1,
        "remote command must be one SSH argument: {args:?}"
    );
    assert!(
        args[..target].windows(2).any(|pair| pair == ["-F", "none"]),
        "{args:?}"
    );

    // A real POSIX shell parses the exact remote command string captured from
    // the OpenSSH invocation; verify all argument boundaries and bytes.
    let parsed = Command::new("/bin/sh")
        .arg("-c")
        .arg(remote)
        .output()
        .unwrap();
    assert!(
        parsed.status.success(),
        "{}",
        String::from_utf8_lossy(&parsed.stderr)
    );
    let expected_args = [
        "space arg",
        "/tmp/path with space/line\nbreak/'quote",
        "single'quote",
        "double\"quote",
        "$HOME",
        "back\\slash",
        "line\nbreak",
        "Привет",
        "",
        "-leading-option",
    ];
    let mut expected = Vec::new();
    for arg in expected_args {
        expected.extend_from_slice(arg.as_bytes());
        expected.push(0);
    }
    assert_eq!(parsed.stdout, expected);

    // Even with an adversarial user config, the exact managed options used by
    // vmcrate's direct-IP transport must not load ProxyCommand or forwarding.
    let ssh_config = env.tmp.join("home/.ssh/config");
    fs::create_dir_all(ssh_config.parent().unwrap()).unwrap();
    fs::write(
        &ssh_config,
        "Host *\n    ProxyCommand /usr/bin/touch /tmp/vmcrate-ssh-config-was-loaded\n    ForwardAgent yes\n    ForwardX11 yes\n",
    )
    .unwrap();
    let mut inspect = Command::new("ssh");
    inspect.arg("-G");
    inspect.args(&args[..target]);
    inspect.arg(&args[target]);
    inspect.env("HOME", env.tmp.join("home"));
    let output = inspect.output().expect("run OpenSSH config inspection");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config = String::from_utf8_lossy(&output.stdout);
    assert!(!config.contains("/usr/bin/touch"), "{config}");
    assert!(
        config.lines().any(|line| line == "forwardagent no"),
        "{config}"
    );
    assert!(
        config.lines().any(|line| line == "forwardx11 no"),
        "{config}"
    );
    assert!(
        config.lines().any(|line| line == "identityagent none"),
        "{config}"
    );
    assert!(
        config
            .lines()
            .any(|line| line == "globalknownhostsfile none"),
        "{config}"
    );
    env.kill_runners();
}

/// keyinstall without `expect` (VMCRATE_EXPECT_BIN empty forces the native
/// carrier): OpenSSH's own askpass facility must carry the password — out of
/// argv, out of any script — and the delivered value must reach ssh
/// byte-for-byte through the environment.
#[test]
fn native_askpass_carrier_autofills_keyinstall_without_expect() {
    let env = setup("ssh-native-keyinstall");
    install_native_ssh_recorder(&env);
    let password = "pa ss\"$&'word";
    env.run(&["create", env.vm.as_str(), "--pass", password], &[]);
    env.run(&["start", env.vm.as_str()], &[]);
    fs::write(
        env.state_dir().join("id_ed25519_sandbox.pub"),
        "ssh-ed25519 AAA-fake-key vmcrate-sandbox\n",
    )
    .unwrap();

    let out = env.run(
        &["keyinstall", env.vm.as_str()],
        &[("VMCRATE_EXPECT_BIN", ""), ("FAKE_SSH_EXIT", "0")],
    );
    common::assert_success(&out, "keyinstall via the native carrier");

    let args = argv_args(&env);
    let target = args
        .iter()
        .position(|arg| arg == "admin@192.168.64.2")
        .unwrap();
    assert!(
        args[..target].windows(2).any(|pair| pair == ["-F", "none"]),
        "managed options must stay in place: {args:?}"
    );
    assert!(
        !args.iter().any(|arg| arg == "BatchMode=yes"),
        "password auth must not degrade to BatchMode: {args:?}"
    );
    assert_eq!(
        args[target + 1..].len(),
        1,
        "the authorized_keys command is one ssh argument: {args:?}"
    );
    assert!(
        args.last().unwrap().contains("authorized_keys")
            && args.last().unwrap().contains("ssh-ed25519 AAA-fake-key"),
        "{args:?}"
    );
    // the password never travels in argv (the recorder's dump IS argv)
    let joined = args.join("\u{1}");
    assert!(
        !joined.contains(password),
        "argv leaked the password: {args:?}"
    );

    // the askpass environment hand-off: REQUIRE=force and the helper path
    let require = fs::read_to_string(env.tmp.join("fake/askpass.require")).unwrap();
    assert_eq!(require, "force", "askpass must be forced for determinism");
    let helper = fs::read_to_string(env.tmp.join("fake/askpass.path")).unwrap();
    let helper_path = env.state_dir().join("ssh-askpass");
    assert_eq!(
        std::path::Path::new(&helper),
        helper_path.as_path(),
        "the helper lives under the private state dir"
    );

    // the helper itself: 0700, secret-free content, and a real byte-for-byte
    // delivery when invoked the way OpenSSH invokes it
    let mode = fs::metadata(&helper_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "the askpass helper must be 0700");
    let script = fs::read_to_string(&helper_path).unwrap();
    assert!(script.contains("$VMCRATE_SSH_PASS"), "{script}");
    assert!(!script.contains(password), "the helper leaked the password");
    let delivered = Command::new(&helper_path)
        .env("VMCRATE_SSH_PASS", password)
        .output()
        .expect("run the askpass helper");
    assert_eq!(delivered.stdout, format!("{password}\n").as_bytes());

    // ssh received the same bytes through the environment, and only there
    let pass_dump = fs::read_to_string(env.tmp.join("fake/askpass.pass")).unwrap();
    assert_eq!(pass_dump, password);
    assert!(
        !env.tmp.join("fake/legacy.expect.pass").exists(),
        "the native carrier must not export the expect-era variable"
    );
    // no blind stdin feed outside -tt flows (the recorder drains stdin)
    let stdin_dump = fs::read_to_string(env.tmp.join("fake/stdin.dump")).unwrap();
    assert_eq!(stdin_dump, "", "stdin must stay empty without -tt");
    env.kill_runners();
}

/// Without a configured password there is nobody to answer a prompt in these
/// non-tty flows: the native carrier must fail fast in BatchMode with the
/// ssh stderr quoted — and leave no askpass machinery behind.
#[test]
fn native_carrier_without_password_fails_fast_in_batchmode() {
    let env = setup("ssh-native-batch");
    install_native_ssh_recorder(&env);
    env.run(&["create", env.vm.as_str(), "--pass", ""], &[]);
    env.run(&["start", env.vm.as_str()], &[]);
    fs::write(
        env.state_dir().join("id_ed25519_sandbox.pub"),
        "ssh-ed25519 AAA-fake-key vmcrate-sandbox\n",
    )
    .unwrap();

    let out = env.run(
        &["keyinstall", env.vm.as_str()],
        &[
            ("VMCRATE_EXPECT_BIN", ""),
            ("FAKE_SSH_EXIT", "255"),
            ("FAKE_SSH_STDERR", "Permission denied (publickey,password)"),
        ],
    );
    common::assert_fail(&out, "keyinstall without a password");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("BatchMode"),
        "must name the BatchMode policy: {err}"
    );
    assert!(
        err.contains("Permission denied (publickey,password)"),
        "the ssh stderr tail must surface: {err}"
    );
    assert!(
        err.contains("keyinstall into"),
        "the recovery hint must surface: {err}"
    );

    let args = argv_args(&env);
    assert!(
        args.windows(2).any(|pair| pair == ["-o", "BatchMode=yes"]),
        "{args:?}"
    );
    assert!(
        !env.tmp.join("fake/askpass.path").exists(),
        "no askpass env without a password"
    );
    assert!(
        !env.state_dir().join("ssh-askpass").exists(),
        "no helper is written without a password"
    );
    env.kill_runners();
}

/// The net.rs sudo step runs under `-tt`: the native carrier must answer a
/// remote sudo prompt by pre-feeding the password through the forwarded
/// stdin (the pty buffers it until sudo reads it) — the stdin passthrough
/// the expect `send` used to provide. Proven end to end on `compose up`
/// with linked guests.
#[test]
fn native_carrier_feeds_the_sudo_password_through_tty_stdin() {
    let env = setup("ssh-native-tty");
    install_native_ssh_recorder(&env);
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: a\n    links: [b]\n  - name: b\n",
    )
    .unwrap();
    env.run(&["init"], &[]);
    let f = compose_file.to_str().unwrap().to_string();

    let out = env.run(
        &["compose", "-f", &f, "up"],
        &[("VMCRATE_EXPECT_BIN", ""), ("FAKE_SSH_EXIT", "0")],
    );
    common::assert_success(&out, "compose up via the native carrier");

    // the hosts upload + the sudo install both happened
    let scp_log = fs::read_to_string(env.tmp.join("fake/scp.log")).unwrap();
    assert!(scp_log.contains("vmcrate-hosts-"), "{scp_log}");
    let ssh_log = fs::read_to_string(env.tmp.join("fake/ssh.log")).unwrap();
    assert!(
        ssh_log.contains("sudo sh -c 'cat /tmp/vmcrate-hosts-"),
        "{ssh_log}"
    );

    // the final sudo call ran under -tt with the password pre-fed on stdin
    let args = argv_args(&env);
    assert!(args.iter().any(|arg| arg == "-tt"), "{args:?}");
    assert!(!args.iter().any(|arg| arg == "BatchMode=yes"), "{args:?}");
    let stdin_dump = fs::read_to_string(env.tmp.join("fake/stdin.dump")).unwrap();
    assert_eq!(
        stdin_dump, "admin\n",
        "the sudo password must arrive on stdin"
    );
    let pass_dump = fs::read_to_string(env.tmp.join("fake/askpass.pass")).unwrap();
    assert_eq!(
        pass_dump, "admin",
        "ssh auth uses the same password out of band"
    );
    env.kill_runners();
}

/// Carrier selection: with `expect` available (the fake one on PATH) the
/// historical carrier still serves keyinstall and the ssh binary is never
/// spawned for it — the proven macOS path, unchanged.
#[test]
fn expect_carrier_still_serves_keyinstall_when_available() {
    let env = setup("ssh-expect-carrier");
    install_native_ssh_recorder(&env);
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);
    fs::write(
        env.state_dir().join("id_ed25519_sandbox.pub"),
        "ssh-ed25519 AAA-fake-key vmcrate-sandbox\n",
    )
    .unwrap();

    let out = env.run(
        &["keyinstall", env.vm.as_str()],
        &[("FAKE_EXPECT_EXIT", "0")],
    );
    common::assert_success(&out, "keyinstall via the expect carrier");

    let script = fs::read_to_string(env.tmp.join("fake/expect.script")).unwrap();
    assert!(script.contains("$env(VMCRATE_EXPECT_PASS)"), "{script}");
    // start's `ssh … true` key probe may appear in the log, but the
    // keyinstall payload itself must travel only through expect
    let ssh_log = fs::read_to_string(env.tmp.join("fake/ssh.log")).unwrap_or_default();
    assert!(
        !ssh_log.contains("authorized_keys"),
        "the expect carrier must not spawn ssh for keyinstall: {ssh_log}"
    );
    assert!(
        !env.state_dir().join("ssh-askpass").exists(),
        "no native helper on the expect carrier"
    );
    env.kill_runners();
}
