//! Full-cycle end-to-end test against the REAL Tart on this machine.
//!
//! Gated: runs only with `VMCRATE_E2E=1`
//! (`VMCRATE_E2E=1 cargo test --test e2e -- --nocapture`). Everything else in
//! the repo tests against shims — fast and hermetic; this one exercises the
//! real hypervisor path: init → create → up → keyinstall → exec → mount in
//! guest → secret push → provision → stop → rm, with the state isolated
//! in a temp HOME and the VM destroyed even on failure (a Drop guard, the same
//! idea as testutil::TempDir).
//!
//! Requires: Tart 2.x installed, its base image pulled once (`tart pull`),
//! Apple Silicon. No network needed after the image is cached.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const GATE: &str = "VMCRATE_E2E";

/// Everything the cycle needs, torn down on Drop even after a failed assert.
struct E2e {
    /// Isolated HOME: $HOME/Dev/vmcrate-e2e-<pid>/home
    root: PathBuf,
    /// The full VM name: sandbox-e2e-<pid>
    vm: String,
}

impl Drop for E2e {
    fn drop(&mut self) {
        // best effort: a failed assert must not leak a running VM or state
        let _ = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
            .args(["rm", &self.vm, "-f"])
            .env("HOME", self.root.join("home"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl E2e {
    /// None when the gate is off or the real tart is unavailable — the test
    /// body then returns early (the Rust-native way to skip).
    fn new() -> Option<E2e> {
        if std::env::var(GATE).as_deref() != Ok("1") {
            eprintln!("skipped: set {GATE}=1 to run the real-Tart full cycle");
            return None;
        }
        if Command::new("tart").arg("--version").output().is_err() {
            eprintln!("skipped: the real `tart` binary is not on PATH");
            return None;
        }
        // test data lives under $HOME/Dev — never /tmp (a system zone the
        // mount policy forbids)
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let root = Path::new(&base)
            .join("Dev")
            .join(format!("vmcrate-e2e-{}", std::process::id()));
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("hello.txt"), "e2e marker\n").unwrap();
        Some(E2e {
            vm: format!("sandbox-e2e-{}", std::process::id()),
            root,
        })
    }

    /// Run vmcrate with the isolated environment; the REAL tart is used —
    /// VMCRATE_TART_BIN is removed so the child sees the real binary.
    fn run(&self, args: &[&str], stdin: Option<&str>) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vmcrate"));
        cmd.args(args)
            .env("HOME", self.root.join("home"))
            .env("VMCRATE_ALLOWED_MOUNT_ROOTS", &self.root)
            .env("VMCRATE_IP_WAIT_SECONDS", "180")
            .env_remove("VMCRATE_TART_BIN");
        match stdin {
            Some(text) => {
                use std::io::Write;
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let mut child = cmd.spawn().expect("spawn vmcrate");
                child
                    .stdin
                    .as_mut()
                    .expect("stdin")
                    .write_all(text.as_bytes())
                    .expect("write stdin");
                child.wait_with_output().expect("wait vmcrate")
            }
            None => cmd.output().expect("spawn vmcrate"),
        }
    }

    fn assert_success(&self, out: &Output, what: &str) {
        assert!(
            out.status.success(),
            "{what} failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The raw `tart list` state column for our VM (the honest source; the
    /// same shape the tart backend parses: Source Name … State).
    fn real_tart_state(&self) -> String {
        let out = Command::new("tart")
            .arg("list")
            .output()
            .expect("tart list");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .skip(1)
            .find(|l| l.split_whitespace().nth(1) == Some(self.vm.as_str()))
            .and_then(|l| l.split_whitespace().last().map(str::to_string))
            .unwrap_or_else(|| "absent".to_string())
    }
}

#[test]
fn full_cycle_on_real_tart() {
    let Some(e2e) = E2e::new() else {
        return;
    };
    let name = e2e.vm.as_str();

    // 1. init: the sandbox ssh key exists
    let out = e2e.run(&["init"], None);
    e2e.assert_success(&out, "init");
    assert!(
        e2e.root.join("home/.vmcrate/id_ed25519_sandbox").is_file(),
        "init generated the sandbox key"
    );

    // 2. create: a REAL clone of the cached base image + a real mount
    let mount_spec = format!("{}:work", e2e.root.join("proj").display());
    let out = e2e.run(&["create", name, "--mount", &mount_spec], None);
    e2e.assert_success(&out, "create");
    assert!(
        e2e.root
            .join("home/.vmcrate")
            .join(format!("{name}.conf"))
            .is_file(),
        "the .conf exists"
    );
    assert_eq!(
        e2e.real_tart_state(),
        "stopped",
        "the VM exists in real tart"
    );

    // 3. up: the real boot, waiting for a DHCP lease (the slow part)
    let out = e2e.run(&["start", name], None);
    e2e.assert_success(&out, "start");
    let conf =
        fs::read_to_string(e2e.root.join("home/.vmcrate").join(format!("{name}.conf"))).unwrap();
    let ip = conf
        .lines()
        .find(|l| l.starts_with("IP="))
        .and_then(|l| l.split_once('=').map(|(_, v)| v.to_string()))
        .unwrap_or_default();
    assert!(!ip.is_empty(), "the guest got an IP: {conf}");
    assert_eq!(e2e.real_tart_state(), "running", "tart reports running");
    // the managed ~/.ssh/config block appeared
    let ssh_config = fs::read_to_string(e2e.root.join("home/.ssh/config")).unwrap();
    assert!(ssh_config.contains(&format!("Host {name}")), "{ssh_config}");
    let known_hosts = e2e.root.join("home/.vmcrate/ssh_known_hosts");
    let pinned = Command::new("ssh-keygen")
        .args(["-F", name, "-f"])
        .arg(&known_hosts)
        .output()
        .expect("ssh-keygen -F");
    assert!(pinned.status.success(), "the VM host key was pinned");

    // 4. keyinstall: the expect password fill against a REAL guest
    let out = e2e.run(&["keyinstall", name], None);
    e2e.assert_success(&out, "keyinstall");

    // 5. exec over the real ssh: the guest answers
    let out = e2e.run(&["exec", name, "uname", "-m"], None);
    e2e.assert_success(&out, "exec uname");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("arm"),
        "Apple Silicon guest: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 6. the real VirtioFS mount is visible inside the guest
    let out = e2e.run(
        &[
            "exec",
            name,
            "sh",
            "-c",
            "test -d \"/Volumes/My Shared Files/work\" && echo MOUNT_OK",
        ],
        None,
    );
    e2e.assert_success(&out, "exec mount check");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("MOUNT_OK"),
        "the mount is visible in the guest: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 7. a secret travels to the real guest over scp
    let out = e2e.run(
        &["secret", name, "set", "E2E_TOKEN"],
        Some("e2e-secret-42\n"),
    );
    e2e.assert_success(&out, "secret set");
    let out = e2e.run(&["secret", name, "push"], None);
    e2e.assert_success(&out, "secret push");
    let out = e2e.run(
        &[
            "exec",
            name,
            "sh",
            "-c",
            "test -f ~/vmcrate-secrets/E2E_TOKEN && echo SECRET_OK",
        ],
        None,
    );
    e2e.assert_success(&out, "exec secret check");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("SECRET_OK"),
        "the secret reached the guest: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 8. provisioning runs a real script inside the guest, marker is written
    let script = e2e.root.join("bootstrap.sh");
    fs::write(&script, "echo e2e-provisioned\n").unwrap();
    let out = e2e.run(
        &["provision", name, "--script", script.to_str().unwrap()],
        None,
    );
    e2e.assert_success(&out, "provision");
    let markers = e2e.root.join("home/.vmcrate/provisioned").join(name);
    assert_eq!(fs::read_dir(&markers).unwrap().count(), 1, "marker written");

    // 9. the audit log saw the security-relevant decisions
    let audit = fs::read_to_string(e2e.root.join("home/.vmcrate/logs").join("audit.log")).unwrap();
    assert!(audit.contains("mount_allowed"), "{audit}");
    assert!(audit.contains("secret_pushed"), "{audit}");
    assert!(audit.contains("provision_step_done"), "{audit}");

    // 10. stop: the real VM leaves the running state
    let out = e2e.run(&["stop", name], None);
    e2e.assert_success(&out, "stop");
    assert_eq!(e2e.real_tart_state(), "stopped", "stopped for real");

    // 11. rm: the VM disappears from real tart, metadata and ssh-config go
    let out = e2e.run(&["rm", name, "-f"], None);
    e2e.assert_success(&out, "rm");
    assert_eq!(e2e.real_tart_state(), "absent", "the VM is gone from tart");
    assert!(
        !e2e.root
            .join("home/.vmcrate")
            .join(format!("{name}.conf"))
            .exists(),
        "the metadata is gone"
    );
    let ssh_config = fs::read_to_string(e2e.root.join("home/.ssh/config")).unwrap();
    assert!(
        !ssh_config.contains(&format!("Host {name}")),
        "{ssh_config}"
    );
    let pinned = Command::new("ssh-keygen")
        .args(["-F", name, "-f"])
        .arg(&known_hosts)
        .output()
        .expect("ssh-keygen -F after rm");
    assert!(!pinned.status.success(), "rm removed the VM's host key");
} // E2e::drop fires here too — the guard re-destroys in case an assert failed
