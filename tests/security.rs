// Security integration tests use Unix file-mode checks and symlinks.
#![cfg(unix)]

//! The dedicated security regression suite — sandbox-escape attempts only.
//!
//! The main `cli` binary tests behaviour; this one attacks it. Every test
//! here tries to get the guest (or an attacker steering the CLI) something
//! it must never have: a system path, a path outside the whitelist, secret
//! files, secret values in process arguments or logs. Policies under test:
//!
//! * system zones are forbidden even with `--force`;
//! * canonicalization kills `..` traversal and symlink escapes;
//! * the secret storage itself is never mountable;
//! * secret-named files block a mount (deny), `--force` is a loud,
//!   audited exception, sanitized copies exclude them entirely;
//! * secret values and guest passwords never appear in argv or logs.

mod common;

use common::{assert_fail, assert_success, setup};
use std::fs;
use std::os::unix::fs::PermissionsExt;

/// System zones refuse every flag combination — the guest must never see
/// `/etc`, `/usr`, the user's home or anything under `/private`.
#[test]
fn system_zones_refuse_every_bypass() {
    let env = setup("sec-zones");
    env.run(&["create", env.vm.as_str()], &[]);
    let home = env.tmp.join("home");
    // the zone list comes from the platform seam: the same paths the policy
    // denies on THIS host (macOS zones do not exist on Linux runners and
    // vice versa, so hardcoding them here would test the wrong platform)
    let zones = vmcrate::platform::system_zones(vmcrate::platform::detect_host());
    let mut paths: Vec<String> = zones
        .exact
        .iter()
        .chain(zones.prefixes.iter())
        .map(|s| s.to_string())
        .collect();
    paths.push(home.to_str().unwrap().to_string());
    for path in paths {
        for force in [false, true] {
            let mut args = vec!["mount", env.vm.as_str(), "add", path.as_str()];
            if force {
                args.push("--force");
            }
            let add = env.run(&args, &[]);
            assert_fail(&add, &format!("mount add {path} (force={force})"));
            let err = String::from_utf8_lossy(&add.stderr);
            assert!(
                err.contains("forbidden by the security policy"),
                "{path}: {err}"
            );
        }
    }
    // nothing slipped into the mounts file
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap_or_default();
    assert!(mounts.trim().is_empty(), "{mounts}");
    env.kill_runners();
}

/// `..` traversal and symlinks must not smuggle an outside directory past
/// the whitelist: the decision is made on the canonicalized path.
#[test]
fn traversal_and_symlinks_cannot_escape_the_whitelist() {
    let env = setup("sec-traverse");
    env.run(&["create", env.vm.as_str()], &[]);
    let proj = env.project("proj", &[("work/keep.txt", "x\n")]);
    // the whitelist is proj itself — one level above it is already outside
    let root = proj.to_str().unwrap().to_string();
    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            &format!("{}/work/../..", proj.display()),
            "escape",
        ],
        &[("VMCRATE_ALLOWED_MOUNT_ROOTS", &root)],
    );
    assert_fail(&add, "traversal above the whitelisted root");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("outside the ALLOWED_MOUNT_ROOTS"), "{err}");

    // a symlink inside the whitelist pointing at a system zone
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc", proj.join("evil")).unwrap();
        let add = env.run(
            &[
                "mount",
                env.vm.as_str(),
                "add",
                proj.join("evil").to_str().unwrap(),
            ],
            &[("VMCRATE_ALLOWED_MOUNT_ROOTS", &root)],
        );
        assert_fail(&add, "symlink escape");
        let err = String::from_utf8_lossy(&add.stderr);
        assert!(err.contains("system zone"), "{err}");
    }
    env.kill_runners();
}

/// The secret storage on the host must never travel into a guest — not even
/// a subdirectory of it, whitelisted or not.
#[test]
fn secrets_storage_is_never_mountable() {
    let env = setup("sec-store");
    env.run(&["create", env.vm.as_str()], &[]);
    let store = env.state_dir().join("secrets");
    fs::create_dir_all(store.join(&env.vm)).unwrap();

    let add = env.run(
        &["mount", env.vm.as_str(), "add", store.to_str().unwrap()],
        &[],
    );
    assert_fail(&add, "mount of the secrets storage");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("secrets storage"), "{err}");

    // a stored secret makes the whole storage unmountable — and --force
    // changes nothing about the storage itself
    let out = env.run_with_stdin(
        &["secret", env.vm.as_str(), "set", "TOKEN"],
        &[],
        None,
        Some("v\n".to_string()),
    );
    assert_success(&out, "secret set");
    let add_force = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            store.join(&env.vm).to_str().unwrap(),
            "--force",
        ],
        &[],
    );
    assert_fail(&add_force, "mount of one VM's secret dir with --force");
    env.kill_runners();
}

/// Secret-named files deny the whole mount by default; the denial lists
/// every finding, touches nothing and lands in the audit trail.
#[test]
fn secret_patterns_deny_the_mount_and_are_audited() {
    let env = setup("sec-deny");
    let leaky = env.project(
        "leaky",
        &[
            (".env", "TOKEN=hunter2\n"),
            (".ssh/id_rsa", "PRIVATE KEY\n"),
            ("server.pem", "CERT\n"),
            (".git-credentials", "https://u:p@host\n"),
            ("code.py", "print(1)\n"),
        ],
    );
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &["mount", env.vm.as_str(), "add", leaky.to_str().unwrap()],
        &[],
    );
    assert_fail(&add, "mount of a leaky directory");
    let err = String::from_utf8_lossy(&add.stderr);
    for finding in [".env", "id_rsa", "server.pem", ".git-credentials"] {
        assert!(err.contains(finding), "{finding} must be listed: {err}");
    }
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap_or_default();
    assert!(
        mounts.trim().is_empty(),
        "the denial must not write: {mounts}"
    );

    let audit =
        fs::read_to_string(env.state_dir().join("logs").join("audit.log")).unwrap_or_default();
    assert!(audit.contains("mount_denied"), "{audit}");
    assert!(audit.contains("secret policy deny"), "{audit}");
    env.kill_runners();
}

/// `--force` is a conscious, loudly warned, audited exception — not a silent
/// success.
#[test]
fn force_is_a_loud_audited_exception() {
    let env = setup("sec-force");
    let leaky = env.project("leaky", &[(".env", "TOKEN=hunter2\n")]);
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            leaky.to_str().unwrap(),
            "work",
            "--force",
        ],
        &[],
    );
    assert_success(&add, "mount add --force");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("WARNING"), "{err}");
    assert!(err.contains("would get access to them"), "{err}");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(mounts.contains("force"), "{mounts}");
    let audit =
        fs::read_to_string(env.state_dir().join("logs").join("audit.log")).unwrap_or_default();
    assert!(
        audit.contains("secret policy force"),
        "the bypass must be audited: {audit}"
    );
    env.kill_runners();
}

/// A sanitized mount never carries secret-named files into the copy — at any
/// depth, even where the bounded policy scan would have stopped looking.
#[test]
fn sanitized_copies_exclude_every_secret() {
    let env = setup("sec-sanitize");
    let leaky = env.project(
        "leaky",
        &[
            (".env", "TOKEN=hunter2\n"),
            ("app.py", "print(1)\n"),
            ("sub/.ssh/id_rsa", "PRIVATE KEY\n"),
            ("sub/code.rs", "fn main() {}\n"),
        ],
    );
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            leaky.to_str().unwrap(),
            "work",
            "--sanitize",
        ],
        &[],
    );
    assert_success(&add, "sanitized mount of a leaky directory");

    let copy = env.state_dir().join("sync").join(&env.vm).join("work");
    assert!(copy.join("app.py").is_file(), "code travels: {copy:?}");
    assert!(copy.join("sub/code.rs").is_file(), "nested code travels");
    assert!(!copy.join(".env").exists(), ".env must not travel");
    assert!(
        !copy.join("sub/.ssh/id_rsa").exists(),
        "nested secrets must not travel"
    );
    // and the guest side is marked read-only
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(mounts.contains("sanitize"), "{mounts}");
    env.kill_runners();
}

/// A secret's value exists only on stdin and inside the host storage: it is
/// never in argv, never in the shims' argument logs, never in the listing.
#[test]
fn secret_values_stay_out_of_argv_and_logs() {
    let env = setup("sec-secret");
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);
    env.run(&["keyinstall", env.vm.as_str()], &[]);
    let value = "S3cr3t-Value-42";

    let set = env.run_with_stdin(
        &["secret", env.vm.as_str(), "set", "TOKEN"],
        &[],
        None,
        Some(format!("{value}\n")),
    );
    assert_success(&set, "secret set from stdin");

    let push = env.run(
        &["secret", env.vm.as_str(), "push"],
        &[("FAKE_SCP_EXIT", "0"), ("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&push, "secret push");

    let all = env.run(&["secret", env.vm.as_str(), "list"], &[]);
    assert_success(&all, "secret all");
    let stdout = String::from_utf8_lossy(&all.stdout);
    assert!(stdout.contains("TOKEN"), "{stdout}");
    assert!(
        !stdout.contains(value),
        "the listing must not show the value"
    );

    // every shim log stays clean
    for log in ["calls.log", "ssh.log", "scp.log"] {
        let text = fs::read_to_string(env.tmp.join("fake").join(log)).unwrap_or_default();
        assert!(!text.contains(value), "{log} leaked the value: {text}");
    }
    // the scp transfer references the file, not the value
    let scp = fs::read_to_string(env.tmp.join("fake").join("scp.log")).unwrap_or_default();
    assert!(scp.contains("TOKEN"), "{scp}");

    // the stored file is private on the host
    let stored = env.state_dir().join("secrets").join(&env.vm).join("TOKEN");
    let mode = fs::metadata(&stored).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the stored secret must be 0600");
    env.kill_runners();
}

/// The guest password travels through the expect script's stdin, never
/// through process arguments that `ps` could show.
#[test]
fn guest_password_stays_out_of_process_arguments() {
    let env = setup("sec-pass");
    let password = "P@ss!2024-Xy";
    let out = env.run(
        &[
            "create",
            env.vm.as_str(),
            "--user",
            "me",
            "--pass",
            password,
        ],
        &[],
    );
    assert_success(&out, "create with a password");
    for log in ["calls.log", "ssh.log", "scp.log"] {
        let text = fs::read_to_string(env.tmp.join("fake").join(log)).unwrap_or_default();
        assert!(!text.contains(password), "{log} leaked the password");
    }
    env.kill_runners();
}

/// Shell syntax is forwarded only through an explicit guest `sh -c` command.
#[test]
fn exec_encodes_explicit_guest_shell_command() {
    let env = setup("sec-exec");
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);
    let out = env.run(
        &[
            "exec",
            env.vm.as_str(),
            "sh",
            "-c",
            "rm -rf / --no-preserve-root",
        ],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "exec passes through");
    let ssh = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert!(
        ssh.contains("'sh' '-c' 'rm -rf / --no-preserve-root'"),
        "{ssh}"
    );
    // This fake-SSH assertion checks the encoded string only. Exact argument
    // boundaries are exercised by the focused POSIX parser test.
    env.kill_runners();
}

/// The compose layer goes through the same gate: a compose file cannot sneak a
/// forbidden mount past `compose up`.
#[test]
fn compose_mounts_pass_the_same_security_gate() {
    let env = setup("sec-compose");
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: sneaky\n    mounts: [/etc:system]\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();

    let started = env.run(&["compose", "-f", &f, "up"], &[]);
    assert_fail(&started, "compose up with a system-zone mount");
    let err = String::from_utf8_lossy(&started.stderr);
    assert!(err.contains("forbidden by the security policy"), "{err}");
    env.kill_runners();
}

/// VM names become file names under the state dir and are interpolated into
/// guest shell snippets (the provision preamble, the authorized_keys pair
/// tags) — traversal and shell metacharacters must be refused at the boundary.
#[test]
fn vm_names_reject_traversal_and_shell_metacharacters() {
    let env = setup("sec-names");
    for bad in ["../../evil", "a/b", "a b", "a'b", "a\"b", "a;id"] {
        let out = env.run(&["create", bad], &[]);
        assert_fail(&out, &format!("create {bad}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("VM name"), "{bad}: {stderr}");
    }
    // nothing escaped the state dir: no conf file appeared for a rejected name
    let leaks = fs::read_dir(env.state_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().ends_with(".conf"));
    assert!(!leaks, "rejected names must not create state files");
    assert!(!env.tmp.join("evil.conf").exists(), "no traversal artifact");
}

/// SSH_USER becomes the ssh target and is interpolated into the expect script
/// on the host — metacharacters are refused when the conf is written.
#[test]
fn ssh_user_rejects_metacharacters_at_create() {
    let env = setup("sec-user");
    for user in ["a b", "a;b", "a'b", "a\"b", "a$(id)"] {
        let out = env.run(&["create", env.vm.as_str(), "--user", user], &[]);
        assert_fail(&out, &format!("create --user {user}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("SSH user"), "{user}: {stderr}");
    }
    // the rejected users left no conf behind
    assert!(!env.state_dir().join(format!("{}.conf", env.vm)).exists());
}

/// .conf is a KEY=value-per-line format: a newline inside a value would forge
/// extra keys (e.g. a second SSH_PASSWORD) — create refuses such values.
#[test]
fn create_rejects_newlines_in_credentials_and_image() {
    let env = setup("sec-conf");
    let out = env.run(
        &["create", env.vm.as_str(), "--pass", "p\nSSH_PASSWORD=evil"],
        &[],
    );
    assert_fail(&out, "password with a newline");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("control characters"), "{stderr}");

    let out = env.run(
        &["create", env.vm.as_str(), "--image", "img\ninjected=1"],
        &[],
    );
    assert_fail(&out, "image with a newline");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("control characters"), "{stderr}");
}

/// The password reaches the expect script out of band (process environment):
/// a hostile value must never appear inside the Tcl script itself.
#[test]
fn password_travels_out_of_band_to_expect() {
    let env = setup("sec-expect");
    env.run(&["init"], &[]);
    let hostile = "pa\"ss[wo$rd";
    env.run(&["create", env.vm.as_str(), "--pass", hostile], &[]);
    env.run(&["start", env.vm.as_str()], &[]);
    let out = env.run(
        &["keyinstall", env.vm.as_str()],
        &[("FAKE_EXPECT_EXIT", "0")],
    );
    assert_success(&out, "keyinstall with a hostile password");

    let script = fs::read_to_string(env.tmp.join("fake").join("expect.script")).unwrap();
    assert!(script.contains("$env(VMCRATE_EXPECT_PASS)"), "{script}");
    assert!(
        !script.contains(hostile),
        "the password leaked into the script: {script}"
    );
    // the password reached expect through the environment, byte-for-byte
    let pass = fs::read_to_string(env.tmp.join("fake").join("expect.pass")).unwrap();
    assert_eq!(pass, hostile);
    // the authorized_keys command stays intact inside the Tcl string
    assert!(script.contains("echo 'ssh-ed25519"), "{script}");
    env.kill_runners();
}

/// A mount alias becomes a directory under $STATE_DIR/sync/<vm>/ on the host:
/// traversal in the alias must be refused before anything is written.
#[test]
fn mount_alias_rejects_traversal() {
    let env = setup("sec-alias");
    let proj = env.project("proj", &[("f.txt", "x\n")]);
    env.run(&["create", env.vm.as_str()], &[]);
    for spec in [
        format!("{}:../../evil", proj.display()),
        format!("{}:a/b", proj.display()),
    ] {
        let out = env.run(&["mount", env.vm.as_str(), "add", &spec], &[]);
        assert_fail(&out, &format!("mount add {spec}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("mount alias"), "{spec}: {stderr}");
    }
    // the sanitized-copy tree was never polluted outside the VM's own dir
    assert!(!env.state_dir().join("sync").join("evil").exists());
    assert!(!env.state_dir().join("evil").exists());
}

/// Guest connections use only the vmcrate identity and pin each host key in
/// the vmcrate trust store under a stable per-VM alias.
#[test]
fn ssh_always_uses_the_sandbox_identity() {
    let env = setup("sec-sshopts");
    env.run(&["init"], &[]);
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);
    // exec goes out over BatchMode ssh; the fake logs every argument
    let out = env.run(
        &["exec", env.vm.as_str(), "echo", "ok"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "exec with the sandbox key");
    let log = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    let key = env
        .state_dir()
        .join("id_ed25519_sandbox")
        .display()
        .to_string();
    assert!(log.contains(&format!("-i {key}")), "{log}");
    assert!(log.contains("IdentitiesOnly=yes"), "{log}");
    assert!(log.contains("StrictHostKeyChecking=accept-new"), "{log}");
    assert!(
        log.contains(&format!(
            "UserKnownHostsFile={}",
            env.state_dir().join("ssh_known_hosts").display()
        )),
        "{log}"
    );
    assert!(log.contains(&format!("HostKeyAlias={}", env.vm)), "{log}");
    // the host's own default identities must never be offered
    assert!(!log.contains("id_rsa"), "{log}");
    assert!(!log.contains("id_ecdsa"), "{log}");
    env.kill_runners();
}
