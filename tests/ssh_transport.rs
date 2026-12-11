//! Focused tests for OpenSSH's remote-command and managed-control boundaries.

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
