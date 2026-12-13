// CLI integration tests use Unix shell shims and file-mode assertions.
#![cfg(unix)]

//! vmcrate integration tests against a fake `tart` (a bash shim).
//!
//! Covers the full create → up → all → stop → rm cycle, the security
//! policies (deny/warn/force), system zones, gui/headless switching, the disk
//! and rosetta options, ssh-config sync and sanitized mounts. The real tart
//! never runs — every call goes to the shim via TART_BIN.
mod common;

use common::{assert_fail, assert_success, out_str, setup};

use std::fs;
use std::io::BufRead as _;
use std::os::unix::fs::PermissionsExt;

#[test]
fn full_cycle_create_up_list_stop_destroy() {
    let env = setup("cycle");
    let proj = env.project("proj", &[("main.rs", "fn main() {}\n")]);

    let create = env.run(
        &[
            "create",
            env.vm.as_str(),
            "--mount",
            &format!("{}:work", proj.display()),
        ],
        &[],
    );
    assert_success(&create, "create");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(
        conf.contains("BASE_IMAGE=ghcr.io/cirruslabs/macos-tahoe-base:latest"),
        "{conf}"
    );
    assert!(
        conf.contains("OS=macos") && conf.contains("CPU=4") && conf.contains("MEMORY_MB=4096"),
        "{conf}"
    );
    assert!(conf.contains("CREATED="), "{conf}");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert_eq!(mounts, format!("{}\twork\n", proj.display()), "{mounts}");
    assert!(
        env.calls_log()
            .lines()
            .any(|l| l.starts_with("clone ghcr.io/")),
        "no clone call"
    );

    let started = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&started, "start");
    let started_out = String::from_utf8_lossy(&started.stdout);
    assert!(
        started_out.contains("is running, IP: 192.168.64.2"),
        "{started_out}"
    );
    assert!(
        env.state_dir().join(format!("{}.pid", env.vm)).is_file(),
        "the pid file"
    );
    let log = env.calls_log();
    assert!(
        log.contains(&format!("set {} --cpu 4 --memory 4096", env.vm)),
        "{log}"
    );
    let run_line = env.run_lines().last().unwrap().clone();
    assert!(run_line.contains("--no-graphics"), "{run_line}");
    assert!(
        run_line.contains(&format!("--dir=work:{}", proj.display())),
        "{run_line}"
    );
    assert!(run_line.ends_with(&format!(" {}", env.vm)), "{run_line}");

    let all = env.run(&["ps"], &[]);
    assert_success(&all, "ps");
    let list_out = String::from_utf8_lossy(&all.stdout);
    assert!(list_out.contains("NAME"), "{list_out}");
    assert!(list_out.contains("BACKEND"), "{list_out}");
    assert!(list_out.contains(&env.vm), "{list_out}");
    assert!(list_out.contains("RUNNING"), "{list_out}");
    assert!(list_out.contains("192.168.64.2"), "{list_out}");
    let ps_row = list_out
        .lines()
        .find(|l| l.starts_with(env.vm.as_str()))
        .unwrap_or_else(|| panic!("row missing: {list_out}"));
    assert!(
        ps_row.split_whitespace().any(|c| c == "tart"),
        "ps must show the per-VM backend column: {ps_row}"
    );

    let stop = env.run(&["stop", env.vm.as_str()], &[]);
    assert_success(&stop, "stop");
    assert!(String::from_utf8_lossy(&stop.stdout).contains("stopped"));
    assert!(
        !env.state_dir().join(format!("{}.pid", env.vm)).exists(),
        "the pid file is gone"
    );

    let rm = env.run(&["rm", env.vm.as_str(), "-f"], &[]);
    assert_success(&rm, "rm -f");
    assert!(String::from_utf8_lossy(&rm.stdout).contains("deleted"));
    assert!(
        !env.state_dir().join(format!("{}.conf", env.vm)).exists(),
        "the conf file is gone"
    );
    assert!(
        !env.state_dir().join(format!("{}.mounts", env.vm)).exists(),
        "the mounts file is gone"
    );
    assert!(
        !env.state_dir().join(format!("{}.pid", env.vm)).exists(),
        "the pid file is gone"
    );
    env.kill_runners();
}

/// C1: the ps BACKEND column falls back to the process-wide backend for
/// legacy confs that predate per-VM backend metadata (the config_for_vm
/// contract), so old sandboxes keep rendering instead of going blank.
/// M1.4: the same holds for the MODE column — a conf without `MODE=` reads
/// as `full` because every pre-M1.4 VM is a full VM.
#[test]
fn ps_backend_column_falls_back_to_the_process_backend_for_legacy_confs() {
    let env = setup("ps-legacy");
    // a legacy conf without a BACKEND entry (and without MODE=)
    fs::write(
        env.state_dir().join(format!("{}.conf", env.vm)),
        "OS=macos\n",
    )
    .unwrap();
    let out = env.run(&["ps"], &[]);
    assert_success(&out, "ps with a legacy conf");
    let ps_out = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(ps_out.contains("BACKEND"), "{ps_out}");
    assert!(ps_out.contains("MODE"), "{ps_out}");
    let row = ps_out
        .lines()
        .find(|l| l.starts_with(env.vm.as_str()))
        .unwrap_or_else(|| panic!("row missing: {ps_out}"));
    let cells: Vec<&str> = row.split_whitespace().collect();
    assert!(
        cells.contains(&"tart"),
        "ps must show the process backend for a legacy conf: {row}"
    );
    // MODE falls back to `full` when the conf predates M1.4
    assert!(
        cells.contains(&"full"),
        "ps must show the full-mode fallback for a legacy conf: {row}"
    );
}

#[test]
fn create_gui_preference_is_persisted_and_start_can_override_it() {
    let env = setup("gui-pref");
    let created = env.run(&["create", env.vm.as_str(), "--gui"], &[]);
    assert_success(&created, "create --gui");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.lines().any(|line| line == "GUI=yes"), "{conf}");

    let started = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&started, "start saved GUI preference");
    let run_line = env.run_lines().last().unwrap().clone();
    assert!(!run_line.contains("--no-graphics"), "{run_line}");

    env.run(&["stop", env.vm.as_str()], &[]);
    let headless = env.run(&["start", env.vm.as_str(), "--headless"], &[]);
    assert_success(&headless, "start --headless override");
    let run_line = env.run_lines().last().unwrap().clone();
    assert!(run_line.contains("--no-graphics"), "{run_line}");
    env.kill_runners();
}

#[test]
fn start_gui_override_and_conflict_and_legacy_default() {
    let env = setup("gui-flags");
    let created = env.run(&["create", env.vm.as_str()], &[]);
    assert_success(&created, "create without GUI preference");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(!conf.lines().any(|line| line.starts_with("GUI=")), "{conf}");

    let both = env.run(&["start", env.vm.as_str(), "--gui", "--headless"], &[]);
    assert_fail(&both, "conflicting start display flags");

    let gui = env.run(&["start", env.vm.as_str(), "--gui"], &[]);
    assert_success(&gui, "start --gui override");
    let run_line = env.run_lines().last().unwrap().clone();
    assert!(!run_line.contains("--no-graphics"), "{run_line}");

    env.run(&["stop", env.vm.as_str()], &[]);
    let default = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&default, "start legacy default");
    let run_line = env.run_lines().last().unwrap().clone();
    assert!(run_line.contains("--no-graphics"), "{run_line}");
    env.kill_runners();
}

#[test]
fn secrets_policy_deny_blocks_mount() {
    let env = setup("deny");
    let proj = env.project(
        "leaky",
        &[(".env", "TOKEN=secret\n"), ("code.py", "print(1)\n")],
    );
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &["mount", env.vm.as_str(), "add", proj.to_str().unwrap()],
        &[],
    );
    assert_fail(&add, "mount add with a secret");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("secret files/directories found"), "{err}");
    assert!(err.contains("    - .env"), "{err}");
    assert!(err.contains("--force"), "{err}");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap_or_default();
    assert!(mounts.trim().is_empty(), "{mounts}");
    env.kill_runners();
}

#[test]
fn secrets_policy_force_overrides() {
    let env = setup("force");
    let proj = env.project("leaky", &[(".env", "TOKEN=secret\n")]);
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            proj.to_str().unwrap(),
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
    env.kill_runners();
}

#[test]
fn secrets_policy_warn_env() {
    let env = setup("warn");
    let proj = env.project("leaky", &[(".env", "TOKEN=secret\n")]);
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &["mount", env.vm.as_str(), "add", proj.to_str().unwrap()],
        &[("VMCRATE_SECRET_POLICY", "warn")],
    );
    assert_success(&add, "mount add with SECRET_POLICY=warn");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("WARNING"), "{err}");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(!mounts.contains("force"), "{mounts}");
    env.kill_runners();
}

#[test]
fn system_zones_always_denied() {
    let env = setup("zones");
    env.run(&["create", env.vm.as_str()], &[]);
    // /etc is a system zone on every supported host (macOS prefixes it, and
    // the Linux zone list does the same); /tmp would be macOS-only — it
    // canonicalizes to /private/tmp there but is a legal path on Linux
    let add = env.run(&["mount", env.vm.as_str(), "add", "/etc"], &[]);
    assert_fail(&add, "mount add /etc");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("system zone"), "{err}");
    assert!(err.contains("forbidden by the security policy"), "{err}");
    // even --force does not help
    let add_force = env.run(&["mount", env.vm.as_str(), "add", "/etc", "--force"], &[]);
    assert_fail(&add_force, "mount add /etc --force");
    let home = env.tmp.join("home");
    let add_home = env.run(
        &["mount", env.vm.as_str(), "add", home.to_str().unwrap()],
        &[],
    );
    assert_fail(&add_home, "mount add $HOME");
    env.kill_runners();
}

#[test]
fn start_twice_fails() {
    let env = setup("up2");
    env.run(&["create", env.vm.as_str()], &[]);
    let started = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&started, "the first start");
    let again = env.run(&["start", env.vm.as_str()], &[]);
    assert_fail(&again, "the second start");
    assert!(String::from_utf8_lossy(&again.stderr).contains("is already running"));
    env.kill_runners();
}

#[test]
fn gui_headless_restart_cycle() {
    let env = setup("mode");
    env.run(&["create", env.vm.as_str()], &[]);
    let started = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&started, "start headless");

    // headless → gui: `restart --gui` restarts without --no-graphics
    let gui = env.run(&["restart", env.vm.as_str(), "--gui"], &[]);
    assert_success(&gui, "restart --gui");
    let gui_out = String::from_utf8_lossy(&gui.stdout);
    assert!(gui_out.contains("restarting"), "{gui_out}");
    let run_lines = env.run_lines();
    assert!(run_lines.len() >= 2, "{run_lines:?}");
    assert!(
        !run_lines.last().unwrap().contains("--no-graphics"),
        "{run_lines:?}"
    );

    // gui → headless: `restart --headless` restarts with --no-graphics
    let headless = env.run(&["restart", env.vm.as_str(), "--headless"], &[]);
    assert_success(&headless, "restart --headless");
    let run_lines = env.run_lines();
    assert!(
        run_lines.last().unwrap().contains("--no-graphics"),
        "{run_lines:?}"
    );

    // headless when already headless — a no-op
    let n_runs = env.run_lines().len();
    let headless2 = env.run(&["restart", env.vm.as_str(), "--headless"], &[]);
    assert_success(&headless2, "headless when already headless");
    assert!(String::from_utf8_lossy(&headless2.stdout).contains("is already running headless"));
    assert_eq!(env.run_lines().len(), n_runs, "no restarts expected");

    // back to gui, then gui when already gui — a no-op
    let gui_again = env.run(&["restart", env.vm.as_str(), "--gui"], &[]);
    assert_success(&gui_again, "gui after headless");
    let n_runs = env.run_lines().len();
    let gui2 = env.run(&["restart", env.vm.as_str(), "--gui"], &[]);
    assert_success(&gui2, "gui when already gui");
    assert!(String::from_utf8_lossy(&gui2.stdout).contains("is already running with graphics"));
    assert_eq!(env.run_lines().len(), n_runs, "no restarts expected");
    env.kill_runners();
}

#[test]
fn destroy_asks_confirmation() {
    let env = setup("confirm");
    env.run(&["create", env.vm.as_str()], &[]);
    // an empty stdin means cancel
    let deny = env.run(&["rm", env.vm.as_str()], &[]);
    assert_success(&deny, "rm without confirmation");
    assert!(String::from_utf8_lossy(&deny.stdout).contains("cancelled"));
    assert!(
        env.state_dir().join(format!("{}.conf", env.vm)).exists(),
        "the VM must survive"
    );
    // stdin "y" means delete
    let yes = env.run_stdin_text(&["rm", env.vm.as_str()], "y\n");
    assert_success(&yes, "rm with confirmation");
    assert!(!env.state_dir().join(format!("{}.conf", env.vm)).exists());
    env.kill_runners();
}

#[test]
fn missing_vm_errors() {
    let env = setup("missing");
    let started = env.run(&["start", env.vm.as_str()], &[]);
    assert_fail(&started, "start of a missing VM");
    let started_err = String::from_utf8_lossy(&started.stderr);
    assert!(
        started_err.contains(&format!("VM '{}' not found", env.vm)),
        "{started_err}"
    );
    // the hint must speak the name as the user would type it (the 'sandbox-'
    // prefix is added automatically), not teach a double-prefixed habit
    let short = env.vm.strip_prefix("sandbox-").unwrap_or(env.vm.as_str());
    assert!(
        started_err.contains(&format!("Create it first: vmcrate create {short}")),
        "{started_err}"
    );
    assert!(started_err.contains("'sandbox-' prefix"), "{started_err}");
    let ssh = env.run(&["ssh", env.vm.as_str()], &[]);
    assert_fail(&ssh, "ssh of a missing VM");
    let mount = env.run(&["mount", env.vm.as_str(), "list"], &[]);
    assert_fail(&mount, "mount of a missing VM");
    assert!(String::from_utf8_lossy(&mount.stderr).contains("not found"));
    env.kill_runners();
}

#[test]
fn pull_requires_argument() {
    let env = setup("pull");
    let pull = env.run(&["pull"], &[]);
    assert_fail(&pull, "pull without an argument");
    assert!(String::from_utf8_lossy(&pull.stderr).contains("usage: vmcrate pull"));
    let pull_ok = env.run(&["pull", "ghcr.io/x/y:tag"], &[]);
    assert_success(&pull_ok, "pull with an image");
    assert!(env.calls_log().contains("pull ghcr.io/x/y:tag"));
    env.kill_runners();
}

#[test]
fn mount_add_remove_list_flow() {
    let env = setup("mountflow");
    let proj = env.project("proj", &[("f.txt", "x")]);
    let docs = env.project("docs", &[("d.txt", "y")]);
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            proj.to_str().unwrap(),
            "work",
            "--ro",
        ],
        &[],
    );
    assert_success(&add, "mount add --ro");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert_eq!(
        mounts,
        format!("{}\twork\tro\n", proj.display()),
        "{mounts}"
    );

    let add2 = env.run(
        &["mount", env.vm.as_str(), "add", docs.to_str().unwrap()],
        &[],
    );
    assert_success(&add2, "mount add without an alias");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    // the default alias is the directory name, no flags
    assert!(
        mounts.contains(&format!("{}\tdocs\n", docs.display())),
        "{mounts}"
    );

    let all = env.run(&["mount", env.vm.as_str(), "list"], &[]);
    assert_success(&all, "mount all");
    let list_out = String::from_utf8_lossy(&all.stdout);
    assert!(
        list_out.contains("HOST -> MOUNT NAME [FLAGS]"),
        "{list_out}"
    );
    assert!(list_out.contains(" [ro]"), "{list_out}");

    let remove = env.run(
        &["mount", env.vm.as_str(), "remove", proj.to_str().unwrap()],
        &[],
    );
    assert_success(&remove, "mount remove");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(!mounts.contains("work"), "{mounts}");
    let remove_again = env.run(
        &["mount", env.vm.as_str(), "remove", proj.to_str().unwrap()],
        &[],
    );
    assert_success(&remove_again, "a repeated remove");
    assert!(String::from_utf8_lossy(&remove_again.stdout).contains("not found"));
    env.kill_runners();
}

#[test]
fn create_disk_option_and_default() {
    let env = setup("disk");
    let create = env.run(&["create", env.vm.as_str(), "--disk", "100"], &[]);
    assert_success(&create, "create --disk 100");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.contains("DISK_GB=100"), "{conf}");
    let log = env.calls_log();
    assert!(
        log.contains(&format!("set {} --disk-size 100", env.vm)),
        "{log}"
    );

    // the default comes from DEFAULT_DISK_GB (the env config layer)
    let vm2 = format!("{}b", env.vm);
    let create2 = env.run(
        &["create", vm2.as_str()],
        &[("VMCRATE_DEFAULT_DISK_GB", "80")],
    );
    assert_success(&create2, "create with DEFAULT_DISK_GB=80");
    let conf2 = fs::read_to_string(env.state_dir().join(format!("{vm2}.conf"))).unwrap();
    assert!(conf2.contains("DISK_GB=80"), "{conf2}");
    assert!(
        env.calls_log()
            .contains(&format!("set {vm2} --disk-size 80")),
        "{}",
        env.calls_log()
    );

    // a non-numeric --disk is rejected before cloning
    let vm3 = format!("{}c", env.vm);
    let bad = env.run(&["create", vm3.as_str(), "--disk", "60GB"], &[]);
    assert_fail(&bad, "create --disk 60GB");
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("expected a size in GB"),
        "{}",
        out_str(&bad)
    );
    env.kill_runners();
}

#[test]
fn create_resource_flags_override_global_defaults() {
    let env = setup("resourceflags");
    let create = env.run(
        &[
            "create",
            env.vm.as_str(),
            "--cpu",
            "8",
            "--memory",
            "8192",
            "--disk",
            "120",
        ],
        &[
            ("VMCRATE_DEFAULT_CPU", "2"),
            ("VMCRATE_DEFAULT_MEMORY_MB", "2048"),
            ("VMCRATE_DEFAULT_DISK_GB", "80"),
        ],
    );
    assert_success(&create, "create with resource flag overrides");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.contains("CPU=8\n"), "{conf}");
    assert!(conf.contains("MEMORY_MB=8192\n"), "{conf}");
    assert!(conf.contains("DISK_GB=120\n"), "{conf}");

    let start = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&start, "start with configured resources");
    assert!(
        env.calls_log()
            .contains(&format!("set {} --cpu 8 --memory 8192", env.vm)),
        "{}",
        env.calls_log()
    );
    env.kill_runners();
}

#[test]
fn create_rejects_invalid_resources_before_cloning() {
    let env = setup("badresources");
    for (name, flag, value) in [
        ("bad-cpu", "--cpu", "0"),
        ("bad-memory", "--memory", "4G"),
        ("bad-disk", "--disk", "0"),
    ] {
        let out = env.run(&["create", name, flag, value], &[]);
        assert_fail(&out, "create with an invalid resource value");
    }
    assert!(
        !env.calls_log().contains("clone "),
        "invalid resource values must be rejected before cloning: {}",
        env.calls_log()
    );
    env.kill_runners();
}

#[test]
fn create_rosetta_linux_only() {
    let env = setup("rosetta");
    let create = env.run(
        &["create", env.vm.as_str(), "--os", "linux", "--rosetta"],
        &[],
    );
    assert_success(&create, "create linux --rosetta");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.contains("ROSETTA=yes"), "{conf}");
    let started = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&started, "start linux");
    let run_line = env.run_lines().last().unwrap().clone();
    assert!(run_line.contains("--rosetta rosetta"), "{run_line}");

    // on a macos guest the flag is ignored with a warning
    let env2 = setup("rosetta-macos");
    let create2 = env2.run(&["create", env2.vm.as_str(), "--rosetta"], &[]);
    assert_success(&create2, "create macos --rosetta");
    let err = String::from_utf8_lossy(&create2.stderr);
    assert!(err.contains("only makes sense for Linux"), "{err}");
    let conf2 = fs::read_to_string(env2.state_dir().join(format!("{}.conf", env2.vm))).unwrap();
    assert!(!conf2.contains("ROSETTA"), "{conf2}");
    env.kill_runners();
    env2.kill_runners();
}

#[test]
fn ssh_config_managed_block() {
    let env = setup("sshconf");
    env.run(&["create", env.vm.as_str()], &[]);
    let started = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&started, "start");
    let started_out = String::from_utf8_lossy(&started.stdout);
    assert!(started_out.contains("updated"), "{started_out}");

    let conf_path = env.tmp.join("home/.ssh/config");
    let s = fs::read_to_string(&conf_path).unwrap();
    assert!(s.contains("# BEGIN vmcrate-managed"), "{s}");
    assert!(s.contains(&format!("Host {}", env.vm)), "{s}");
    assert!(s.contains("HostName 192.168.64.2"), "{s}");
    assert!(s.contains("User admin"), "{s}");
    assert!(s.contains("IdentityFile"), "{s}");
    assert_eq!(s.matches("# BEGIN vmcrate-managed").count(), 1, "{s}");

    // a repeated up (after stop) does not duplicate the block
    env.run(&["stop", env.vm.as_str()], &[]);
    let started2 = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&started2, "a repeated start");
    let s2 = fs::read_to_string(&conf_path).unwrap();
    assert_eq!(s2.matches("# BEGIN vmcrate-managed").count(), 1, "{s2}");
    assert!(s2.contains("HostName 192.168.64.2"), "{s2}");

    // rm removes the entry together with the block
    env.run(&["rm", env.vm.as_str(), "-f"], &[]);
    let s3 = fs::read_to_string(&conf_path).unwrap();
    assert!(!s3.contains("# BEGIN vmcrate-managed"), "{s3}");
    assert!(!s3.contains(&format!("Host {}", env.vm)), "{s3}");
    env.kill_runners();
}

#[test]
fn ssh_config_sync_can_be_disabled() {
    let env = setup("sshoff");
    env.run(&["create", env.vm.as_str()], &[]);
    let started = env.run(
        &["start", env.vm.as_str()],
        &[("VMCRATE_SSH_CONFIG_SYNC", "no")],
    );
    assert_success(&started, "start with SSH_CONFIG_SYNC=no");
    assert!(
        !env.tmp.join("home/.ssh/config").exists(),
        "~/.ssh/config must not be created"
    );
    env.kill_runners();
}

#[test]
fn sanitized_mount_flow() {
    let env = setup("sanitize");
    let proj = env.project(
        "proj",
        &[
            (".env", "TOKEN=secret\n"),
            ("app.rs", "fn main() {}\n"),
            ("sub/inner.txt", "x"),
        ],
    );
    env.run(&["create", env.vm.as_str()], &[]);

    // a secret does NOT block a sanitized mount — it is excluded from the copy
    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            proj.to_str().unwrap(),
            "work",
            "--sanitize",
        ],
        &[],
    );
    assert_success(&add, "mount add --sanitize");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(mounts.contains("sanitize"), "{mounts}");
    let copy = env.state_dir().join("sync").join(&env.vm).join("work");
    assert!(
        copy.join("app.rs").is_file(),
        "the file is in the copy: {copy:?}"
    );
    assert!(
        copy.join("sub/inner.txt").is_file(),
        "nested files are copied"
    );
    assert!(
        !copy.join(".env").exists(),
        "the secret must not reach the copy"
    );

    // up mounts the COPY and read-only
    let started = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&started, "start");
    let run_line = env.run_lines().last().unwrap().clone();
    assert!(
        run_line.contains(&format!("--dir=work:{}:ro", copy.display())),
        "{run_line}"
    );
    assert!(
        !run_line.contains(&format!("--dir=work:{}", proj.display())),
        "the original must not be mounted: {run_line}"
    );

    // sync refreshes the copy from the original
    fs::write(proj.join("app.rs"), "fn changed() {}\n").unwrap();
    let sync = env.run(&["sync", env.vm.as_str()], &[]);
    assert_success(&sync, "sync");
    let content = fs::read_to_string(copy.join("app.rs")).unwrap();
    assert!(content.contains("changed"), "{content}");
    env.kill_runners();
}

#[test]
fn sync_without_sanitized_mounts_is_noop() {
    let env = setup("syncnone");
    env.run(&["create", env.vm.as_str()], &[]);
    let sync = env.run(&["sync", env.vm.as_str()], &[]);
    assert_success(&sync, "sync without sanitized mounts");
    assert!(String::from_utf8_lossy(&sync.stdout).contains("no sanitized mounts"));
    let missing = env.run(&["sync", "ghost-vm"], &[]);
    assert_fail(&missing, "sync of a missing VM");
    env.kill_runners();
}

#[test]
fn init_creates_ssh_key_and_is_idempotent() {
    let env = setup("init");
    let init = env.run(&["init"], &[]);
    assert_success(&init, "init");
    let out = String::from_utf8_lossy(&init.stdout);
    assert!(out.contains("tart: tart 2.42-fake"), "{out}");
    assert!(out.contains("SSH key generated"), "{out}");
    assert!(env.state_dir().join("id_ed25519_sandbox").is_file());
    assert!(env.state_dir().join("id_ed25519_sandbox.pub").is_file());

    // a repeated init must not regenerate the key
    let again = env.run(&["init"], &[]);
    assert_success(&again, "second init");
    assert!(String::from_utf8_lossy(&again.stdout).contains("already exists"));
    env.kill_runners();
}

#[test]
fn init_backend_selection_persists_to_config_file() {
    let env = setup("init-backend");
    // M1.4: --driver is the primary spelling of the backend axis
    let out = env.run(
        &["init", "--driver", "vetu"],
        &[("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap())],
    );
    assert_success(&out, "init with vetu driver");
    // the version probe rides the selected backend's binary
    let out = out_str(&out);
    assert!(out.contains("vetu: vetu 0.3-fake"), "{out}");
    assert!(
        !out.contains("deprecated"),
        "--driver is the primary spelling and must not warn: {out}"
    );
    let config = fs::read_to_string(env.tmp.join("home/.config/vmcrate/config.toml")).unwrap();
    assert!(config.contains("backend = \"vetu\""), "{config}");
}

#[test]
fn init_backend_hyperv_fails_closed_on_a_non_windows_host() {
    // A2.2: the Hyper-V adapter landed but is Windows-only (a PowerShell/
    // Get-VM surface). On this (non-Windows CI) host `init --backend hyperv`
    // must refuse loudly through the adapter's fail-closed require, and must
    // not persist the selection or touch the state dir.
    let env = setup("init-hyperv");
    let out = env.run(&["init", "--backend", "hyperv"], &[]);
    assert_fail(&out, "init with hyperv backend");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("hyperv"), "{stderr}");
    assert!(stderr.contains("requires a Windows host"), "{stderr}");
    let config = env.tmp.join("home/.config/vmcrate/config.toml");
    assert!(
        !config.exists(),
        "the failed hyperv selection must not be persisted"
    );
    assert!(
        !env.state_dir().join("id_ed25519_sandbox").exists(),
        "the key must not be created when the backend is unavailable"
    );
    env.kill_runners();
}

#[test]
fn hyperv_backend_fails_closed_off_windows_without_spawning_powershell() {
    // The fail-closed posture end to end through the real binary: every
    // VM-mutating command refuses before any PowerShell process can start,
    // no matter how capable the configured PowerShell looks — the gate is
    // the Windows-only host gate, not the binary. The fake powershell shim
    // (VMCRATE_HYPERV_POWERSHELL) logs every invocation, so an EMPTY log
    // proves the stub never shelled out.
    let env = setup("hyperv-stub");
    let extra = [
        ("VMCRATE_BACKEND", "hyperv"),
        (
            "VMCRATE_HYPERV_POWERSHELL",
            env.powershell_shim.to_str().unwrap(),
        ),
    ];
    // a host-gated create refuses before any state is created
    let create = env.run(&["create", env.vm.as_str(), "--os", "linux"], &extra);
    assert_fail(&create, "create with hyperv backend off Windows");
    let stderr = String::from_utf8_lossy(&create.stderr);
    assert!(stderr.contains("hyperv"), "{stderr}");
    assert!(stderr.contains("Windows"), "{stderr}");
    assert!(
        !env.state_dir().join(format!("{}.conf", env.vm)).exists(),
        "a refused create must not leave VM state behind"
    );
    // the VM registry must not have been touched either
    assert!(
        !env.state_dir().join("hyperv").exists(),
        "no Hyper-V instance registry may be created off Windows"
    );
    // the backend gate fires before any PowerShell process can start
    let stop = env.run(&["stop", env.vm.as_str()], &extra);
    assert_fail(&stop, "stop with hyperv backend off Windows");
    let stop_err = String::from_utf8_lossy(&stop.stderr);
    assert!(stop_err.contains("requires a Windows host"), "{stop_err}");
    assert!(
        env.hyperv_calls_log().is_empty(),
        "the fail-closed stub must never spawn PowerShell: {:?}",
        env.hyperv_calls_log()
    );
    env.kill_runners();
}

#[test]
fn keyinstall_uses_expect_and_reports_result() {
    let env = setup("keyinstall");
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);
    // keyinstall requires the public key (normally produced by init)
    fs::write(
        env.state_dir().join("id_ed25519_sandbox.pub"),
        "ssh-ed25519 AAA-fake-key vmcrate-sandbox\n",
    )
    .unwrap();

    let ok = env.run(
        &["keyinstall", env.vm.as_str()],
        &[("FAKE_EXPECT_EXIT", "0")],
    );
    assert_success(&ok, "keyinstall ok");
    let out = String::from_utf8_lossy(&ok.stdout);
    assert!(out.contains("installing the SSH key"), "{out}");
    assert!(out.contains("done"), "{out}");

    let bad = env.run(
        &["keyinstall", env.vm.as_str()],
        &[("FAKE_EXPECT_EXIT", "3")],
    );
    assert_fail(&bad, "keyinstall failure");
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(err.contains("ssh via expect failed"), "{err}");
    env.kill_runners();
}

#[test]
fn ssh_and_exec_pass_user_ip_and_command() {
    let env = setup("remote");
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);

    let exec = env.run(
        &["exec", env.vm.as_str(), "uname", "-m"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&exec, "exec ok");
    let log = fs::read_to_string(env.tmp.join("fake/ssh.log")).unwrap();
    assert!(log.contains("BatchMode=yes"), "{log}");
    assert!(log.contains("admin@192.168.64.2"), "{log}");
    assert!(log.contains("'uname' '-m'"), "{log}");

    // interactive ssh has no BatchMode
    let ssh = env.run(&["ssh", env.vm.as_str()], &[("FAKE_SSH_EXIT", "0")]);
    assert_success(&ssh, "ssh ok");
    let log = fs::read_to_string(env.tmp.join("fake/ssh.log")).unwrap();
    let last = log.lines().last().unwrap();
    assert!(!last.contains("BatchMode"), "{last}");
    assert!(last.contains("admin@192.168.64.2"), "{last}");

    // the ssh exit code propagates (exec semantics)
    let failed = env.run(
        &["exec", env.vm.as_str(), "false"],
        &[("FAKE_SSH_EXIT", "7")],
    );
    assert_eq!(failed.status.code(), Some(7), "{}", out_str(&failed));
    env.kill_runners();
}

#[test]
fn sanitize_fails_closed_when_rsync_fails() {
    let env = setup("sanrsync");
    let proj = env.project(
        "proj",
        &[("app.rs", "fn main() {}\n"), (".env", "TOKEN=1\n")],
    );
    env.run(&["create", env.vm.as_str()], &[]);

    // mount add: the entry is written before the copy is built — the command
    // fails, but up will retry the sync on the next start
    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            proj.to_str().unwrap(),
            "work",
            "--sanitize",
        ],
        &[("RSYNC_FAIL", "1")],
    );
    assert_fail(&add, "mount add --sanitize with a failing rsync");
    assert!(
        String::from_utf8_lossy(&add.stderr).contains("rsync"),
        "{}",
        out_str(&add)
    );

    // up: fail closed — a failed sync must never start the VM
    let started = env.run(&["start", env.vm.as_str()], &[("RSYNC_FAIL", "1")]);
    assert_fail(&started, "start with a failing rsync");
    assert!(
        String::from_utf8_lossy(&started.stderr).contains("rsync"),
        "{}",
        out_str(&started)
    );
    assert!(
        !env.run_lines().iter().any(|l| l.contains(&env.vm)),
        "the VM must not start: {}",
        env.calls_log()
    );
    env.kill_runners();
}

#[test]
fn config_toml_layer_applies() {
    let env = setup("toml");
    let cfg_dir = env.tmp.join("home/.config/vmcrate");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("config.toml"),
        "default_cpu = 6\ndefault_memory_mb = 8192\ndefault_disk_gb = 77\nssh_config_sync = false\n",
    )
    .unwrap();

    let create = env.run(&["create", env.vm.as_str()], &[]);
    assert_success(&create, "create with a TOML config");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.contains("CPU=6\n"), "{conf}");
    assert!(conf.contains("MEMORY_MB=8192\n"), "{conf}");
    assert!(conf.contains("DISK_GB=77"), "{conf}");
    assert!(
        env.calls_log()
            .contains(&format!("set {} --disk-size 77", env.vm)),
        "{}",
        env.calls_log()
    );

    // ssh_config_sync = false → ~/.ssh/config must not be created
    let started = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&started, "start");
    assert!(
        env.calls_log()
            .contains(&format!("set {} --cpu 6 --memory 8192", env.vm)),
        "{}",
        env.calls_log()
    );
    assert!(
        !env.tmp.join("home/.ssh/config").exists(),
        "~/.ssh/config must not be created"
    );
    env.kill_runners();
}

#[test]
fn config_toml_prefix_and_cpu_apply() {
    let env = setup("cfgtoml");
    let cfg_dir = env.tmp.join("home/.config/vmcrate");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("config.toml"),
        "default_cpu = 7\nvm_name_prefix = \"sb-\"\n",
    )
    .unwrap();

    // the name gets the sb- prefix, the config supplies the CPU default
    let create = env.run(&["create", "worker", "--image", "local-base"], &[]);
    assert_success(&create, "create with config.toml");
    let conf = fs::read_to_string(env.state_dir().join("sb-worker.conf")).unwrap();
    assert!(conf.contains("CPU=7"), "{conf}");
    assert!(conf.contains("BASE_IMAGE=local-base"), "{conf}");
    let log = env.calls_log();
    assert!(log.contains("clone local-base sb-worker"), "{log}");
    assert!(
        log.contains("set sb-worker --disk-size"),
        "the disk default must still apply: {log}"
    );
    env.kill_runners();
}

#[test]
fn ip_command_reports_missing_and_running() {
    let env = setup("ipcmd");
    let missing = env.run(&["ip", "ghost-vm"], &[]);
    assert_fail(&missing, "ip of a missing VM");
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("is not running"),
        "{}",
        out_str(&missing)
    );

    env.run(&["create", env.vm.as_str()], &[]);
    let started = env.run(&["start", env.vm.as_str()], &[]);
    assert_success(&started, "start");
    let ip = env.run(&["ip", env.vm.as_str()], &[]);
    assert_success(&ip, "ip of a running VM");
    assert_eq!(String::from_utf8_lossy(&ip.stdout).trim(), "192.168.64.2");
    env.kill_runners();
}

#[test]
fn broken_state_dir_fails_fast_with_error() {
    let env = setup("baddir");
    // the state dir points at an existing FILE → ensure() fails → clean exit 1
    let blocker = env.tmp.join("blocker");
    fs::write(&blocker, "x").unwrap();
    let out = env.run(&["ps"], &[("VMCRATE_STATE_DIR", blocker.to_str().unwrap())]);
    assert_fail(&out, "a broken state dir must fail fast");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("ERROR:"), "{err}");
}

#[test]
fn windows_guest_is_rejected_clearly() {
    let env = setup("winguest");
    let create = env.run(&["create", env.vm.as_str(), "--os", "windows"], &[]);
    assert_fail(&create, "create --os windows");
    let err = String::from_utf8_lossy(&create.stderr);
    assert!(
        err.contains("Windows guests are not supported yet"),
        "{err}"
    );
    // nothing may be created for an unsupported guest
    assert!(
        !env.state_dir().join(format!("{}.conf", env.vm)).exists(),
        "no conf file for an unsupported guest"
    );
    env.kill_runners();
}

#[test]
fn linux_guest_gets_linux_mount_paths() {
    let env = setup("linmounts");
    let proj = env.project("proj", &[("f.txt", "x")]);
    env.run(&["create", env.vm.as_str(), "--os", "linux"], &[]);

    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            proj.to_str().unwrap(),
            "work",
        ],
        &[],
    );
    assert_success(&add, "mount add on a linux guest");
    let out = String::from_utf8_lossy(&add.stdout);
    assert!(out.contains("/mnt/shared/work"), "{out}");

    let all = env.run(&["mount", env.vm.as_str(), "list"], &[]);
    assert_success(&all, "mount all on a linux guest");
    let list_out = String::from_utf8_lossy(&all.stdout);
    assert!(
        list_out.contains("guest mount root: /mnt/shared"),
        "{list_out}"
    );
    assert!(list_out.contains("# guest: /mnt/shared/work"), "{list_out}");
    env.kill_runners();
}

#[test]
fn security_decisions_land_in_audit_log() {
    let env = setup("audit");
    env.run(&["create", &env.vm], &[("RUST_LOG", "")]);
    // /etc is a system zone — denied regardless of the whitelist
    let out = env.run(&["mount", &env.vm, "add", "/etc"], &[("RUST_LOG", "")]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("forbidden by the security policy"),
        "{stderr}"
    );
    let audit = fs::read_to_string(env.state_dir().join("logs").join("audit.log")).unwrap();
    assert!(audit.contains("mount_denied"), "{audit}");
    assert!(audit.contains("/etc"), "{audit}");
}

#[test]
fn verbose_flag_enables_debug_output_on_stderr() {
    let env = setup("verbose");
    let out = env.run(&["-v", "ps"], &[("RUST_LOG", "")]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("dispatching command"), "{stderr}");
}

#[test]
fn default_stderr_has_no_debug_noise() {
    let env = setup("quiet-default");
    let out = env.run(&["ps"], &[("RUST_LOG", "")]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("dispatching command"), "{stderr}");
}

#[test]
fn create_with_linux_os_pulls_the_linux_image() {
    let env = setup("os-linux");
    let out = env.run(&["create", &env.vm, "--os", "linux"], &[("RUST_LOG", "")]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // regression: the old code cloned the default macOS image for a Linux VM
    let calls = fs::read_to_string(env.tmp.join("fake").join("calls.log")).unwrap();
    assert!(
        calls.contains("clone ghcr.io/cirruslabs/ubuntu:latest"),
        "{calls}"
    );
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.contains("OS=linux"), "{conf}");
}

#[test]
fn os_list_reports_the_catalog() {
    let env = setup("os-list");
    env.run(&["create", &env.vm], &[("RUST_LOG", "")]);

    let out = env.run(&["os", "list"], &[("RUST_LOG", "")]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ubuntu"), "{stdout}");
    assert!(stdout.contains("reserved"), "{stdout}");

    let vetu = env.run(
        &["os", "list"],
        &[
            ("VMCRATE_BACKEND", "vetu"),
            ("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap()),
        ],
    );
    let stdout = String::from_utf8_lossy(&vetu.stdout);
    assert!(stdout.contains("backend: vetu"), "{stdout}");
    assert!(stdout.contains("unsupported by vetu"), "{stdout}");
    assert!(stdout.contains("linux"), "{stdout}");
    let linux = stdout
        .lines()
        .find(|line| line.starts_with("linux "))
        .unwrap_or_else(|| panic!("Linux guest row missing: {stdout}"));
    let columns: Vec<_> = linux.split_whitespace().collect();
    assert_eq!(columns[2], "no", "Rosetta column: {linux}");
    assert_eq!(columns[3], "yes", "default column: {linux}");
    assert_eq!(columns[4], "supported", "status column: {linux}");
}

#[test]
fn info_shows_the_vm_facts() {
    let env = setup("info");
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);

    let out = env.run(&["info", env.vm.as_str()], &[]);
    assert_success(&out, "info of a live VM");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("os:      macos"), "{stdout}");
    assert!(stdout.contains("tahoe-base"), "{stdout}");
    assert!(stdout.contains("state:   running"), "{stdout}");
    assert!(stdout.contains("ip:      192.168.64.2"), "{stdout}");
    assert!(stdout.contains("mounts:  none"), "{stdout}");
    assert!(stdout.contains("secrets: 0"), "{stdout}");
    assert!(stdout.contains("docker:  disabled"), "{stdout}");

    // the facts of a missing VM fail with the canonical error
    let missing = env.run(&["info", "ghost-vm"], &[]);
    assert_fail(&missing, "info of a missing VM");
}

#[test]
fn host_docker_access_is_disabled_by_default_and_rejects_macos_guests() {
    let env = setup("docker-access");
    let created = env.run(&["create", env.vm.as_str()], &[]);
    assert_success(&created, "create default macOS guest");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(
        !conf.contains("DOCKER_ACCESS="),
        "Docker must be off by default: {conf}"
    );

    let enable = env.run(&["docker", "enable", env.vm.as_str()], &[]);
    assert_fail(&enable, "enable host Docker access for macOS guest");
    assert!(
        String::from_utf8_lossy(&enable.stderr).contains("requires a Linux guest"),
        "{}",
        out_str(&enable)
    );
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(
        !conf.contains("DOCKER_ACCESS="),
        "failed opt-in must not persist: {conf}"
    );
}

#[test]
fn cp_copies_host_to_guest_and_back() {
    let env = setup("cp");
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);

    let host_file = env.tmp.join("pushed.txt");
    fs::write(&host_file, "payload").unwrap();
    let out = env.run(
        &[
            "cp",
            host_file.to_str().unwrap(),
            &format!("{}:/tmp/pushed.txt", env.vm),
        ],
        &[],
    );
    assert_success(&out, "cp host → guest");
    let log = env.scp_log();
    assert!(log.contains("admin@192.168.64.2:/tmp/pushed.txt"), "{log}");

    let out = env.run(
        &["cp", &format!("{}:/tmp/out.txt", env.vm), "/dev/null"],
        &[],
    );
    assert_success(&out, "cp guest → host");
    let log = env.scp_log();
    assert!(log.contains("admin@192.168.64.2:/tmp/out.txt"), "{log}");

    // docker syntax rules: exactly one side must name the VM
    let bad = env.run(&["cp", "/a", "/b"], &[]);
    assert_fail(&bad, "cp without a VM side");
    let both = env.run(
        &["cp", &format!("{}:/a", env.vm), &format!("{}:/b", env.vm)],
        &[],
    );
    assert_fail(&both, "cp with both sides naming a VM");
    env.kill_runners();
}

#[test]
fn mount_multi_add_and_remove_by_alias() {
    let env = setup("mountmulti");
    let a = env.project("projA", &[]);
    let b = env.project("projB", &[]);
    let c = env.project("projC", &[]);
    env.run(&["create", env.vm.as_str()], &[]);

    // several paths in one call via --path (spec syntax)
    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            "--path",
            a.to_str().unwrap(),
            "--path",
            &format!("{}:work", b.to_str().unwrap()),
        ],
        &[],
    );
    assert_success(&add, "mount multi add");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert_eq!(
        mounts.lines().filter(|l| !l.is_empty()).count(),
        2,
        "{mounts}"
    );

    // a duplicate alias inside one call is rejected before touching .mounts
    let dup = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            "--path",
            &format!("{}:work", c.to_str().unwrap()),
            "--path",
            &format!("{}:work", b.to_str().unwrap()),
        ],
        &[],
    );
    assert_fail(&dup, "duplicate alias in one call");

    // an alias already bound to another host is rejected on add
    let clash = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            "--path",
            &format!("{}:work", c.to_str().unwrap()),
        ],
        &[],
    );
    assert_fail(&clash, "alias bound to another host");

    // remove by alias — the host path may be gone, the alias is enough
    let rm = env.run(
        &["mount", env.vm.as_str(), "remove", "--alias", "work"],
        &[],
    );
    assert_success(&rm, "remove by alias");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(!mounts.contains("work"), "{mounts}");
    env.kill_runners();
}

#[test]
fn secret_lifecycle_set_list_push_rm_and_storage_denied() {
    let env = setup("secrets");
    env.run(&["create", env.vm.as_str()], &[]);

    // the value goes through stdin, never argv
    let out = env.run_with_stdin(
        &["secret", env.vm.as_str(), "set", "NPM_TOKEN"],
        &[],
        None,
        Some("abc123\n".to_string()),
    );
    assert_success(&out, "secret set");
    let secret_file = env
        .state_dir()
        .join("secrets")
        .join(env.vm.as_str())
        .join("NPM_TOKEN");
    assert_eq!(fs::read_to_string(&secret_file).unwrap(), "abc123");
    let mode = fs::metadata(&secret_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "secret files must be private");

    let out = env.run(&["secret", env.vm.as_str(), "list"], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("NPM_TOKEN"), "{stdout}");
    assert!(!stdout.contains("abc123"), "values must not leak: {stdout}");

    // push: scp + chmod 600 in the guest; scp/ssh logs contain no values
    env.run(&["start", env.vm.as_str()], &[]);
    let out = env.run(
        &["secret", env.vm.as_str(), "push"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "secret push");
    let scp_log = fs::read_to_string(env.tmp.join("fake").join("scp.log")).unwrap();
    assert!(scp_log.contains("~/vmcrate-secrets/NPM_TOKEN"), "{scp_log}");
    assert!(!scp_log.contains("abc123"), "{scp_log}");
    let ssh_log = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert!(ssh_log.contains("chmod 600"), "{ssh_log}");
    assert!(!ssh_log.contains("abc123"), "{ssh_log}");

    // rm: the host copy is gone; the guest cleanup is best effort
    let out = env.run(&["secret", env.vm.as_str(), "rm", "NPM_TOKEN"], &[]);
    assert_success(&out, "secret rm");
    assert!(!secret_file.exists());

    // the secrets storage itself must not be mountable (fail closed)
    let storage = env.state_dir().join("secrets");
    let out = env.run(
        &["mount", env.vm.as_str(), "add", storage.to_str().unwrap()],
        &[],
    );
    assert_fail(&out, "mounting the secrets storage");
    env.kill_runners();
}

#[test]
fn provision_steps_are_idempotent_logged_and_fail_fast() {
    let env = setup("provision");
    let script = env.tmp.join("bootstrap.sh");
    fs::write(&script, "echo installing\n").unwrap();
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);

    // first run executes the step over ssh (/bin/sh -s, script on stdin)
    let out = env.run(
        &[
            "provision",
            env.vm.as_str(),
            "--script",
            script.to_str().unwrap(),
        ],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "provision first run");
    let ssh_log = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert!(ssh_log.contains("/bin/sh -s"), "{ssh_log}");
    let markers = env.state_dir().join("provisioned").join(env.vm.as_str());
    assert_eq!(fs::read_dir(&markers).unwrap().count(), 1);
    let prov_log = env
        .state_dir()
        .join("logs")
        .join(format!("{}.provision.log", env.vm));
    assert!(
        fs::read_to_string(&prov_log).unwrap().contains("bootstrap"),
        "{prov_log:?}"
    );

    // second run skips: no marker growth, no extra ssh call
    let out = env.run(
        &[
            "provision",
            env.vm.as_str(),
            "--script",
            script.to_str().unwrap(),
        ],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "provision second run (skip)");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("already done"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let ssh_log2 = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert_eq!(
        ssh_log2.lines().count(),
        ssh_log.lines().count(),
        "no extra ssh calls on skip"
    );

    // --force re-runs the step
    let out = env.run(
        &[
            "provision",
            env.vm.as_str(),
            "--script",
            script.to_str().unwrap(),
            "--force",
        ],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "provision force");
    let ssh_log3 = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert!(ssh_log3.lines().count() > ssh_log.lines().count());

    // a failing step fails fast with the keyinstall hint and no marker
    fs::write(&script, "exit 3\n").unwrap();
    let out = env.run(
        &[
            "provision",
            env.vm.as_str(),
            "--script",
            script.to_str().unwrap(),
            "--force",
        ],
        &[("FAKE_SSH_EXIT", "1")],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("failed"), "{stderr}");
    assert!(stderr.contains("provision.log"), "{stderr}");
    assert_eq!(fs::read_dir(&markers).unwrap().count(), 1);
    env.kill_runners();
}

#[test]
fn compose_up_ps_down_full_cycle() {
    let env = setup("compose");
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "settings:\n  prefix: cmp-\nvm:\n  - name: web\n    os: macos\n  - name: db\n    os: linux\n    depends_on: [web]\n",
    )
    .unwrap();
    env.run(&["init"], &[]);

    // config validates the file and applies the per-OS image defaults
    let out = env.run(
        &["compose", "-f", compose_file.to_str().unwrap(), "config"],
        &[],
    );
    assert_success(&out, "compose config");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("cmp-web"), "{stdout}");
    assert!(stdout.contains("ubuntu"), "linux default image: {stdout}");

    // up: create in depends_on order, start each level
    let f = compose_file.to_str().unwrap().to_string();
    let out = env.run(&["compose", "-f", &f, "up"], &[]);
    assert_success(&out, "compose up");
    let calls = fs::read_to_string(env.tmp.join("fake").join("calls.log")).unwrap();
    let web_clone = calls.find("clone").expect("web cloned");
    let db_clone = calls
        .find("clone ghcr.io/cirruslabs/ubuntu")
        .expect("db cloned");
    assert!(web_clone < db_clone, "depends_on order violated:\n{calls}");

    // ps is the global docker-ps equivalent — it covers project VMs too
    let out = env.run(&["ps"], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    for vm in ["cmp-web", "cmp-db"] {
        let row = stdout
            .lines()
            .find(|l| l.starts_with(vm))
            .unwrap_or_else(|| panic!("{vm} row missing: {stdout}"));
        assert!(row.contains("RUNNING"), "{row}");
    }

    let out = env.run(&["compose", "-f", &f, "down"], &[]);
    assert_success(&out, "compose down");
    let names = fs::read_to_string(env.tmp.join("fake").join("names")).unwrap();
    assert!(!names.contains("cmp-web"), "{names}");
    assert!(!names.contains("cmp-db"), "{names}");
    env.kill_runners();
}

#[test]
fn compose_config_preserves_per_service_backend_choices_and_up_preflights_host() {
    let env = setup("compose-mixed-backends");
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: tart-svc\n  - name: vetu-svc\n    backend: vetu\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();
    let vars = [("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap())];
    let config = env.run(&["compose", "-f", &f, "config"], &vars);
    assert_success(&config, "compose config with per-service backend");
    let stdout = String::from_utf8_lossy(&config.stdout);
    assert!(stdout.contains("backend: tart"), "{stdout}");
    assert!(stdout.contains("backend: vetu"), "{stdout}");
    assert!(stdout.contains("os: macos"), "{stdout}");
    assert!(stdout.contains("os: linux"), "{stdout}");

    let init = env.run(&["init"], &vars);
    assert_success(&init, "init before mixed-backend compose up");
    let up = env.run(&["compose", "-f", &f, "up"], &vars);
    if cfg!(target_os = "macos") {
        assert_fail(&up, "Vetu is not available on a macOS host");
        assert!(out_str(&up).contains("backend 'vetu' requires a Linux host"));
        assert!(!env.calls_log().contains("clone"), "{}", env.calls_log());
    } else {
        assert_success(&up, "mixed-backend compose up with Tart and Vetu shims");
        let tart_conf = fs::read_to_string(env.state_dir().join("sandbox-tart-svc.conf")).unwrap();
        let vetu_conf = fs::read_to_string(env.state_dir().join("sandbox-vetu-svc.conf")).unwrap();
        assert!(tart_conf.contains("BACKEND=tart"), "{tart_conf}");
        assert!(vetu_conf.contains("BACKEND=vetu"), "{vetu_conf}");
    }
}

#[test]
fn compose_rejects_links_across_backends_before_creation() {
    let env = setup("compose-cross-backend-link");
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(&compose_file, "vm:\n  - name: tart-a\n    links: [vetu-b]\n  - name: vetu-b\n    backend: vetu\n    os: linux\n").unwrap();
    let result = env.run(
        &["compose", "-f", compose_file.to_str().unwrap(), "up"],
        &[],
    );
    assert_fail(&result, "compose link between backends");
    assert!(out_str(&result).contains("requires both services to use Tart"));
    assert!(!env.calls_log().contains("clone"), "{}", env.calls_log());
}

#[test]
fn compose_windows_entry_is_reserved_and_vm_select_works() {
    let env = setup("compose2");
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: a\n  - name: w\n    os: windows\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();

    // the file validates (windows is reserved), but up refuses with the
    // canonical message — keep_going lets the run finish with a report
    let out = env.run(&["compose", "-f", &f, "up", "--keep-going"], &[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not supported yet"), "{stderr}");

    let out = env.run(&["compose", "-f", &f, "config"], &[]);
    assert_success(&out, "compose config keeps the reserved entry");
    env.kill_runners();
}

#[test]
fn compose_net_sync_and_status_wire_linked_guests() {
    let env = setup("net");
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: a\n    links: [b]\n  - name: b\n",
    )
    .unwrap();
    env.run(&["init"], &[]);
    let f = compose_file.to_str().unwrap().to_string();

    // up runs the links wiring as its final step
    let out = env.run(&["compose", "-f", &f, "up"], &[("FAKE_SSH_EXIT", "0")]);
    assert_success(&out, "compose up with links");
    let ssh_log = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert!(ssh_log.contains("cat /etc/hosts"), "{ssh_log}");
    // the sudo step runs through expect (the fake one swallows the script),
    // so the upload itself is what the scp log proves
    let scp_log = fs::read_to_string(env.tmp.join("fake").join("scp.log")).unwrap();
    assert!(scp_log.contains("vmcrate-hosts-"), "{scp_log}");

    // status lists both sides with their IPs
    let out = env.run(
        &["compose", "-f", &f, "net", "status"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "compose net status");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sandbox-a"), "{stdout}");
    assert!(stdout.contains("sandbox-b"), "{stdout}");
    assert!(stdout.contains("192.168.64.2"), "{stdout}");
    env.kill_runners();
}

#[test]
fn net_pair_and_unpair_wire_guest_trust() {
    let env = setup("pair");
    env.run(&["create", env.vm.as_str()], &[]);
    let vm2 = format!("{}2", env.vm);
    env.run(&["create", &vm2], &[]);
    env.run(&["start", env.vm.as_str()], &[]);
    env.run(&["start", &vm2], &[]);

    let out = env.run(
        &["net", "pair", env.vm.as_str(), &vm2],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "net pair");
    let keys = env.state_dir().join("pair-keys");
    assert_eq!(
        fs::read_dir(&keys).unwrap().count(),
        2,
        "host holds the keypair (private + pub)"
    );
    let ssh_log = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert!(ssh_log.contains("authorized_keys"), "{ssh_log}");
    assert!(
        ssh_log.contains(&format!("vmcrate-pair={}", env.vm)),
        "{ssh_log}"
    );

    let out = env.run(
        &["net", "unpair", env.vm.as_str(), &vm2],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "net unpair");
    assert_eq!(
        fs::read_dir(env.state_dir().join("pair-keys"))
            .unwrap()
            .count(),
        0,
        "the keypair leaves with the pairing"
    );
    let ssh_log = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert!(ssh_log.contains("grep -v"), "{ssh_log}");
    env.kill_runners();
}

#[test]
fn mount_multi_add_cli_flags_apply_to_every_path() {
    let env = setup("mountflags");
    let a = env.project("projA", &[]);
    let b = env.project("projB", &[]);
    env.run(&["create", env.vm.as_str()], &[]);

    // --ro applies to every path of the call, spec aliases are kept
    let out = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            "--ro",
            "--path",
            a.to_str().unwrap(),
            "--path",
            &format!("{}:docs", b.to_str().unwrap()),
        ],
        &[],
    );
    assert_success(&out, "multi add with --ro");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(
        mounts.contains(&format!("{}\tprojA\tro", a.display())),
        "{mounts}"
    );
    assert!(
        mounts.contains(&format!("{}\tdocs\tro", b.display())),
        "{mounts}"
    );
    env.kill_runners();
}

#[test]
fn secret_setf_push_key_wipe_and_guest_cleanup() {
    let env = setup("secrets2");
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);

    // setf stores a whole host file (a key, an npmrc, ...)
    let file = env.tmp.join("id_rsa_test");
    fs::write(&file, "PRIVATE-KEY-DATA\n").unwrap();
    let out = env.run(
        &[
            "secret",
            env.vm.as_str(),
            "setf",
            "ID_RSA",
            file.to_str().unwrap(),
        ],
        &[],
    );
    assert_success(&out, "secret setf");
    let out = env.run_with_stdin(
        &["secret", env.vm.as_str(), "set", "NPM_TOKEN"],
        &[],
        None,
        Some("tok-123\n".to_string()),
    );
    assert_success(&out, "secret set");

    // push --key delivers only the named secret
    let out = env.run(
        &["secret", env.vm.as_str(), "push", "--key", "ID_RSA"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "push --key");
    let scp_log = fs::read_to_string(env.tmp.join("fake").join("scp.log")).unwrap();
    assert!(scp_log.contains("ID_RSA"), "{scp_log}");
    assert!(
        !scp_log.contains("NPM_TOKEN"),
        "only the named one: {scp_log}"
    );

    // rm while the VM runs also removes the guest copy
    let out = env.run(
        &["secret", env.vm.as_str(), "rm", "ID_RSA"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "secret rm with a running vm");
    let ssh_log = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert!(
        ssh_log.contains("rm -f ~/vmcrate-secrets/ID_RSA"),
        "{ssh_log}"
    );

    // wipe clears the whole guest secrets directory
    let out = env.run(
        &["secret", env.vm.as_str(), "wipe"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "secret wipe");
    let ssh_log = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert!(ssh_log.contains("rm -rf ~/vmcrate-secrets"), "{ssh_log}");
    env.kill_runners();
}

#[test]
fn provision_only_filter_and_multi_script_markers() {
    let env = setup("provision2");
    let a = env.tmp.join("01-deps.sh");
    let b = env.tmp.join("02-tools.sh");
    fs::write(&a, "echo deps\n").unwrap();
    fs::write(&b, "echo tools\n").unwrap();
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);

    // both scripts run in the declared order, markers get a global sequence
    let out = env.run(
        &[
            "provision",
            env.vm.as_str(),
            "--script",
            a.to_str().unwrap(),
            "--script",
            b.to_str().unwrap(),
        ],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "multi-script provision");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("2 step(s) executed"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let markers = env.state_dir().join("provisioned").join(env.vm.as_str());
    let mut names: Vec<String> = fs::read_dir(&markers)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    // the marker name is <seq>-<slug>; the slug itself carries the script number
    assert_eq!(
        names,
        vec!["01-01-deps.done", "02-02-tools.done"],
        "{names:?}"
    );
    let log = env
        .state_dir()
        .join("logs")
        .join(format!("{}.provision.log", env.vm));
    let log_src = fs::read_to_string(&log).unwrap();
    assert!(
        log_src.find("step 1 01-deps").unwrap() < log_src.find("step 2 02-tools").unwrap(),
        "{log_src}"
    );

    // --only with --force re-runs exactly one step
    fs::remove_dir_all(&markers).unwrap();
    let out = env.run(
        &[
            "provision",
            env.vm.as_str(),
            "--script",
            a.to_str().unwrap(),
            "--script",
            b.to_str().unwrap(),
            "--only",
            "2",
            "--force",
        ],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "provision --only 2 --force");
    let mut names: Vec<String> = fs::read_dir(&markers)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    // a fresh run renumbers from 1 — only the selected step has a marker
    assert_eq!(names, vec!["01-02-tools.done"], "{names:?}");
    env.kill_runners();
}

#[test]
fn compose_profiles_vm_select_exec_logs_and_pull() {
    let env = setup("compose3");
    env.run(&["init"], &[]);
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: base\n  - name: extra\n    os: linux\n    profiles: [full]\n    depends_on: [base]\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();

    // without the profile only the unprofiled VM comes up
    let out = env.run(&["compose", "-f", &f, "up"], &[]);
    assert_success(&out, "compose up without a profile");
    let names = fs::read_to_string(env.tmp.join("fake").join("names")).unwrap();
    assert!(names.contains("sandbox-base"), "{names}");
    assert!(!names.contains("sandbox-extra"), "{names}");
    // exec resolves the VM by name — a wrong pick would target the not yet
    // created extra and fail
    let out = env.run(
        &["compose", "-f", &f, "exec", "base", "uname", "-m"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "compose exec base");

    // --profile full brings the rest up (base already exists — skipped)
    let out = env.run(&["compose", "-f", &f, "up", "--profile", "full"], &[]);
    assert_success(&out, "compose up --profile full");
    let names = fs::read_to_string(env.tmp.join("fake").join("names")).unwrap();
    assert!(names.contains("sandbox-extra"), "{names}");

    // exec delegates the command over ssh
    let out = env.run(
        &["compose", "-f", &f, "exec", "base", "uname", "-m"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "compose exec");
    let ssh_log = fs::read_to_string(env.tmp.join("fake").join("ssh.log")).unwrap();
    assert!(ssh_log.contains("'uname' '-m'"), "{ssh_log}");

    // logs shows the tail of the tart run log
    fs::write(
        env.state_dir().join("logs").join("sandbox-base.log"),
        "line1\nline2\n",
    )
    .unwrap();
    let out = env.run(&["compose", "-f", &f, "logs", "base"], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("line2"), "{stdout}");

    // pull fetches the effective images (the linux default included)
    let out = env.run(&["compose", "-f", &f, "pull"], &[]);
    assert_success(&out, "compose pull");
    let calls = fs::read_to_string(env.tmp.join("fake").join("calls.log")).unwrap();
    assert_eq!(
        calls.matches("pull ghcr.io/cirruslabs/ubuntu").count(),
        1,
        "deduplicated: {calls}"
    );
    env.kill_runners();
}

#[test]
fn compose_down_cleans_ssh_config_and_keep_going_reports() {
    let env = setup("compose4");
    env.run(&["init"], &[]);
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(&compose_file, "vm:\n  - name: solo\n").unwrap();
    let f = compose_file.to_str().unwrap().to_string();

    let out = env.run(&["compose", "-f", &f, "up"], &[]);
    assert_success(&out, "compose up");
    // the managed ~/.ssh/config block knows the VM (ssh_config_sync is on)
    let ssh_config = fs::read_to_string(env.tmp.join("home").join(".ssh").join("config")).unwrap();
    assert!(ssh_config.contains("Host sandbox-solo"), "{ssh_config}");

    let out = env.run(&["compose", "-f", &f, "stop"], &[]);
    assert_success(&out, "compose stop");
    let out = env.run(&["ps"], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let row = stdout
        .lines()
        .find(|l| l.starts_with("sandbox-solo"))
        .unwrap_or_default();
    assert!(row.contains("stopped"), "{stdout}");

    let out = env.run(&["compose", "-f", &f, "down"], &[]);
    assert_success(&out, "compose down");
    let ssh_config = fs::read_to_string(env.tmp.join("home").join(".ssh").join("config")).unwrap();
    assert!(!ssh_config.contains("Host sandbox-solo"), "{ssh_config}");
    // docker-ps semantics: a removed VM leaves the table entirely
    let out = env.run(&["ps"], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("sandbox-solo"), "{stdout}");

    // keep-going: a failing VM is reported, the healthy one still comes up
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: bad\n    os: windows\n  - name: good\n",
    )
    .unwrap();
    let out = env.run(&["compose", "-f", &f, "up", "--keep-going"], &[]);
    assert!(!out.status.success(), "failed VMs surface as exit code 1");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not supported yet"), "{stderr}");
    assert!(stderr.contains("failed VMs: bad"), "{stderr}");
    let names = fs::read_to_string(env.tmp.join("fake").join("names")).unwrap();
    assert!(names.contains("sandbox-good"), "{names}");
    env.kill_runners();
}

#[test]
fn net_sync_is_idempotent_and_push_key_stores_secret() {
    let env = setup("net2");
    env.run(&["init"], &[]);
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: a\n    links: [b]\n  - name: b\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();

    let out = env.run(&["compose", "-f", &f, "up"], &[("FAKE_SSH_EXIT", "0")]);
    assert_success(&out, "compose up with links");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("hosts sync — 2 updated, 0 skipped"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let scp_log = fs::read_to_string(env.tmp.join("fake").join("scp.log")).unwrap();
    let uploads = scp_log.matches("vmcrate-hosts-").count();
    assert!(uploads >= 2, "both linked guests were synced: {scp_log}");
    // the shim keeps the last uploaded hosts file (b's block): it lists the
    // PEER (a), not the guest itself
    let hosts = fs::read_to_string(env.tmp.join("fake").join("hosts")).unwrap();
    assert!(hosts.contains("BEGIN vmcrate-managed"), "{hosts}");
    assert!(
        hosts.contains("192.168.64.2 sandbox-a.vmcrate.local a.vmcrate.local"),
        "{hosts}"
    );

    // the second sync converges to the same content (no block growth)
    let out = env.run(
        &["compose", "-f", &f, "net", "sync"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "second net sync");
    let hosts2 = fs::read_to_string(env.tmp.join("fake").join("hosts")).unwrap();
    assert_eq!(hosts2, hosts, "sync converged to the same block");

    // status reads the block back and reports it as synced
    let out = env.run(
        &["compose", "-f", &f, "net", "status"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "compose net status");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sandbox-a"), "{stdout}");
    assert!(stdout.contains("sandbox-b"), "{stdout}");
    assert!(stdout.contains("192.168.64.2"), "{stdout}");
    assert!(stdout.contains("synced"), "{stdout}");

    // pair --push-key: the private half travels as a proper secret
    let out = env.run(
        &["net", "pair", "a", "b", "--push-key"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "net pair --push-key");
    let out = env.run(&["secret", "a", "list"], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("pair-sandbox-b"), "{stdout}");
    let scp_log = fs::read_to_string(env.tmp.join("fake").join("scp.log")).unwrap();
    assert!(scp_log.contains("pair-sandbox-b"), "{scp_log}");

    // unpair removes the pushed secret together with the authorized line
    let out = env.run(&["net", "unpair", "a", "b"], &[("FAKE_SSH_EXIT", "0")]);
    assert_success(&out, "net unpair");
    let out = env.run(&["secret", "a", "list"], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("pair-sandbox-b"), "{stdout}");
    env.kill_runners();
}

#[test]
fn build_recipe_produces_reusable_stopped_image() {
    let env = setup("build");
    env.run(&["init"], &[]);
    let script = env.tmp.join("01-setup.sh");
    fs::write(&script, "echo building\n").unwrap();
    let recipe = env.tmp.join("Sandboxfile.yaml");
    fs::write(
        &recipe,
        "from: ghcr.io/cirruslabs/macos-tahoe-base:latest\ntag: sandbox-img1\nrun:\n  - scripts/01-setup.sh\n  - echo inline-step\n",
    )
    .unwrap();
    let fake = env.tmp.join("fake");
    fs::create_dir_all(fake.join("scripts")).unwrap();
    fs::write(fake.join("scripts/01-setup.sh"), "echo building\n").unwrap();

    let out = env.run(
        &["build", "-f", recipe.to_str().unwrap()],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "vmcrate build");
    let calls = fs::read_to_string(fake.join("calls.log")).unwrap();
    // the base was cloned into the tag, the tag was booted and stopped
    assert!(
        calls.contains("clone ghcr.io/cirruslabs/macos-tahoe-base:latest sandbox-img1"),
        "{calls}"
    );
    assert!(calls.contains("run --no-graphics sandbox-img1"), "{calls}");
    assert!(
        calls.ends_with("stop sandbox-img1\n") || calls.contains("stop sandbox-img1"),
        "{calls}"
    );
    // both steps ran inside the guest (script file + inline command)
    let ssh_log = fs::read_to_string(fake.join("ssh.log")).unwrap();
    assert_eq!(ssh_log.matches("/bin/sh -s").count(), 2, "{ssh_log}");
    // the built image exists in tart and is stopped
    let names = fs::read_to_string(fake.join("names")).unwrap();
    assert!(names.contains("sandbox-img1"), "{names}");

    // rebuilding over an existing tag is refused
    let out = env.run(
        &["build", "-f", recipe.to_str().unwrap()],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_fail(&out, "rebuild over an existing image");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");
    env.kill_runners();
}

#[test]
fn compose_builds_missing_image_on_demand() {
    let env = setup("composebuild");
    env.run(&["init"], &[]);
    let recipe = env.tmp.join("Sandboxfile.yaml");
    fs::write(
        &recipe,
        "from: ghcr.io/cirruslabs/ubuntu:latest\ntag: sandbox-base-img\nrun:\n  - echo baked\n",
    )
    .unwrap();
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: app\n    build: Sandboxfile.yaml\n    auto_provision: true\n    provision: [bake.sh]\n    secrets: [NPM_TOKEN]\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();
    fs::write(env.tmp.join("bake.sh"), "echo baked\n").unwrap();

    // config shows the build entry
    let out = env.run(&["compose", "-f", &f, "config"], &[]);
    assert_success(&out, "compose config with build");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("build: "), "{stdout}");
    assert!(stdout.contains("sandbox-base-img"), "{stdout}");

    // up builds the missing image, then clones the VM from it
    let out = env.run(&["compose", "-f", &f, "up"], &[("FAKE_SSH_EXIT", "0")]);
    assert_success(&out, "compose up with build");
    let calls = fs::read_to_string(env.tmp.join("fake").join("calls.log")).unwrap();
    assert!(
        calls.contains("clone ghcr.io/cirruslabs/ubuntu:latest sandbox-base-img"),
        "{calls}"
    );
    assert!(
        calls.contains("clone sandbox-base-img sandbox-app"),
        "{calls}"
    );
    // post_up provisioned the freshly created VM from the compose file
    let app_markers = env.state_dir().join("provisioned").join("sandbox-app");
    assert_eq!(
        fs::read_dir(&app_markers).unwrap().count(),
        1,
        "post_up provisioned the VM"
    );
    // a re-run skips the build (the image already exists)
    let pulls = calls.matches("pull ").count();
    let out = env.run_with_stdin(
        &["secret", "app", "set", "NPM_TOKEN"],
        &[],
        None,
        Some("tok-777\n".to_string()),
    );
    assert_success(&out, "secret set for the compose VM");
    let out = env.run(&["compose", "-f", &f, "up"], &[("FAKE_SSH_EXIT", "0")]);
    assert_success(&out, "compose up re-run");
    let calls = fs::read_to_string(env.tmp.join("fake").join("calls.log")).unwrap();
    assert_eq!(
        calls.matches("pull ").count(),
        pulls,
        "no rebuild on re-run"
    );
    // now that the VM exists the secret can be stored; the next up pushes it
    let out = env.run(&["compose", "-f", &f, "up"], &[("FAKE_SSH_EXIT", "0")]);
    assert_success(&out, "compose up pushes the secret");
    let scp_log = fs::read_to_string(env.tmp.join("fake").join("scp.log")).unwrap();
    assert!(scp_log.contains("NPM_TOKEN"), "{scp_log}");
    env.kill_runners();
}

#[test]
fn compose_command_validates_a_minimal_project() {
    let env = setup("alias");
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(&compose_file, "vm:\n  - name: a\n").unwrap();
    let out = env.run(
        &["compose", "-f", compose_file.to_str().unwrap(), "config"],
        &[],
    );
    assert_success(&out, "the compose command validates a minimal project");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sandbox-a"), "{stdout}");
    // a minimal VM prints no empty sections
    assert!(!stdout.contains("  mounts:"), "{stdout}");
    assert!(!stdout.contains("  secrets:"), "{stdout}");
    assert!(!stdout.contains("  provision:"), "{stdout}");
    assert!(!stdout.contains("  links:"), "{stdout}");
    assert!(!stdout.contains("  profiles:"), "{stdout}");
    assert!(!stdout.contains("  depends_on:"), "{stdout}");
}

#[test]
fn compose_rejects_image_and_build_together() {
    let env = setup("composeconf");
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: a\n    image: ghcr.io/cirruslabs/ubuntu:latest\n    build: Sandboxfile.yaml\n",
    )
    .unwrap();
    let out = env.run(
        &["compose", "-f", compose_file.to_str().unwrap(), "config"],
        &[],
    );
    assert_fail(&out, "image + build together");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("either image or build"), "{stderr}");
}

#[test]
fn compose_net_status_distinguishes_down_and_stale() {
    let env = setup("net3");
    env.run(&["init"], &[]);
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: a\n    links: [b]\n  - name: b\n    links: [a]\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();

    // both created, only a is up: a runs but its peer has no IP yet
    env.run(&["create", "a"], &[]);
    env.run(&["create", "b"], &[]);
    env.run(&["start", "a"], &[]);
    let out = env.run(&["compose", "-f", &f, "net", "status"], &[]);
    assert_success(&out, "compose net status with a down peer");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("down"), "{stdout}");
    assert!(!stdout.contains("synced"), "{stdout}");

    // after b comes up the peers are known, but no hosts block was ever
    // synced (this compose was never compose-up-ed) — stale, not synced
    env.run(&["start", "b"], &[]);
    let out = env.run(
        &["compose", "-f", &f, "net", "status"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "compose net status without a synced block");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("stale"), "{stdout}");
    assert!(!stdout.contains("synced"), "{stdout}");
    env.kill_runners();
}

#[test]
fn compose_net_sync_counts_skipped_when_a_peer_is_down() {
    let env = setup("net4");
    env.run(&["init"], &[]);
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: a\n    links: [b]\n  - name: b\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();
    env.run(&["create", "a"], &[]);
    env.run(&["create", "b"], &[]);
    env.run(&["start", "a"], &[]);

    // b is stopped — it cannot be synced and must be counted as skipped
    let out = env.run(
        &["compose", "-f", &f, "net", "sync"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "compose net sync with a down peer");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("1 synced, 1 skipped"), "{stdout}");

    // a ssh failure on the running peer is the Err branch — also counted as
    // skipped, together with the stopped one
    let out = env.run(
        &["compose", "-f", &f, "net", "sync"],
        &[("FAKE_SSH_EXIT", "1")],
    );
    assert_success(&out, "compose net sync with an ssh failure");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("0 synced, 2 skipped"), "{stdout}");
    env.kill_runners();
}

#[test]
fn rust_log_env_beats_cli_flags() {
    let env = setup("rustlog");
    // RUST_LOG is stronger than the flags: debug output without -v
    let out = env.run(&["ps"], &[("RUST_LOG", "debug")]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("dispatching command"), "{stderr}");
}

#[test]
fn compose_up_no_provision_flag_skips_steps() {
    let env = setup("noprov");
    env.run(&["init"], &[]);
    fs::write(env.tmp.join("bake.sh"), "echo baked\n").unwrap();
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: app\n    auto_provision: true\n    provision: [bake.sh]\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();

    // --no-provision must skip the steps: no provision log, no markers
    let out = env.run(
        &["compose", "-f", &f, "up", "--no-provision"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "compose up --no-provision");
    assert!(
        !env.state_dir()
            .join("provisioned")
            .join("sandbox-app")
            .exists(),
        "no markers without provisioning"
    );

    // the plain up provisions afterwards
    let out = env.run(&["compose", "-f", &f, "up"], &[("FAKE_SSH_EXIT", "0")]);
    assert_success(&out, "compose up (provisions now)");
    let app_markers = env.state_dir().join("provisioned").join("sandbox-app");
    assert_eq!(fs::read_dir(&app_markers).unwrap().count(), 1);
    env.kill_runners();
}

#[test]
fn compose_pull_downloads_images_missing_locally() {
    let env = setup("pullmiss");
    env.run(&["init"], &[]);
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: one\n    image: ghcr.io/cirruslabs/fedora:41\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();

    // the image is not local yet — pull must fetch it
    let out = env.run(&["compose", "-f", &f, "pull"], &[]);
    assert_success(&out, "compose pull");
    let calls = fs::read_to_string(env.tmp.join("fake").join("calls.log")).unwrap();
    assert!(
        calls.contains("pull ghcr.io/cirruslabs/fedora:41"),
        "{calls}"
    );
    let names = fs::read_to_string(env.tmp.join("fake").join("names")).unwrap();
    assert!(names.contains("ghcr.io/cirruslabs/fedora:41"), "{names}");
}

#[test]
fn compose_env_interpolates_host_side_config() {
    let env = setup("composeenv");
    let dir = env.project(
        "proj",
        &[
            (
                "vmcrate-compose.yaml",
                "settings:\n  prefix: ${PFX:-sandbox-}\nvm:\n  - name: ${SVC}\n    image: ${IMG}\n    cpu: ${CPU:-4}\n    mounts: [\"${DIR}/src:work\"]\n    provision: [\"${DIR}/init.sh\"]\n",
            ),
            (
                ".env",
                "PFX=team-\nSVC=web\nIMG=ghcr.io/cirruslabs/ubuntu:latest\nDIR=/data\n",
            ),
        ],
    );
    let f = dir
        .join("vmcrate-compose.yaml")
        .to_str()
        .unwrap()
        .to_string();

    // every host-side field picks up its .env value (or the default)
    let out = env.run(&["compose", "-f", &f, "config"], &[]);
    assert_success(&out, "compose config with .env");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("vm team-web:"), "{stdout}");
    assert!(
        stdout.contains("image: ghcr.io/cirruslabs/ubuntu:latest"),
        "{stdout}"
    );
    assert!(stdout.contains("cpu: 4"), "{stdout}");
    assert!(stdout.contains("/data/src:work"), "{stdout}");
    assert!(stdout.contains("/data/init.sh"), "{stdout}");

    // compose precedence: the shell environment wins over the .env file
    let out = env.run(
        &["compose", "-f", &f, "config"],
        &[("IMG", "ghcr.io/other/img:2")],
    );
    assert_success(&out, "shell env overrides .env");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("image: ghcr.io/other/img:2"), "{stdout}");
}

#[test]
fn compose_env_required_variable_fails_closed() {
    let env = setup("envreq");
    let dir = env.project(
        "proj",
        &[(
            "vmcrate-compose.yaml",
            "vm:\n  - name: web\n    image: ${IMG:?set IMG in .env}\n",
        )],
    );
    let f = dir
        .join("vmcrate-compose.yaml")
        .to_str()
        .unwrap()
        .to_string();

    // no .env: the :? operator refuses to guess — the message names the fix
    let out = env.run(&["compose", "-f", &f, "config"], &[]);
    assert_fail(&out, "required variable without .env");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("IMG"), "{stderr}");
    assert!(stderr.contains("set IMG in .env"), "{stderr}");

    // with the value provided the same file validates
    fs::write(dir.join(".env"), "IMG=ghcr.io/cirruslabs/ubuntu:latest\n").unwrap();
    let out = env.run(&["compose", "-f", &f, "config"], &[]);
    assert_success(&out, "required variable provided");
}

#[test]
fn compose_env_file_flag_and_unset_warning() {
    let env = setup("envflag");
    let dir = env.project(
        "proj",
        &[
            (
                "vmcrate-compose.yaml",
                "vm:\n  - name: a\n    image: ${IMG}\n",
            ),
            ("custom.env", "IMG=custom-img\n"),
        ],
    );
    let f = dir
        .join("vmcrate-compose.yaml")
        .to_str()
        .unwrap()
        .to_string();

    // an explicit --env-file must exist (the error names the fact)
    let out = env.run(
        &["compose", "-f", &f, "--env-file", "missing.env", "config"],
        &[],
    );
    assert_fail(&out, "missing --env-file");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("does not exist"), "{stderr}");

    // a valid explicit file feeds the interpolation
    let custom = dir.join("custom.env").to_str().unwrap().to_string();
    let out = env.run(&["compose", "-f", &f, "--env-file", &custom, "config"], &[]);
    assert_success(&out, "--env-file feeds interpolation");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("image: custom-img"), "{stdout}");

    // no .env at all: an unset plain variable degrades to empty with a
    // labeled warning (field + variable name), not an error
    let out = env.run(&["compose", "-f", &f, "config"], &[]);
    assert_success(&out, "unset variable is a warning, not an error");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("WARNING"), "{stderr}");
    assert!(stderr.contains("a: image"), "{stderr}");
    assert!(stderr.contains("'IMG' is not set"), "{stderr}");
}

#[test]
fn build_recipe_uses_env_for_from_and_tag() {
    let env = setup("buildenv");
    env.run(&["init"], &[]);
    let dir = env.project(
        "recipe",
        &[
            (
                "Sandboxfile.yaml",
                "from: ${BASE:?set BASE}\ntag: ${TAG}\nos: linux\nrun:\n  - echo baked\n",
            ),
            (
                ".env",
                "BASE=ghcr.io/cirruslabs/ubuntu:latest\nTAG=envbuilt-img\n",
            ),
        ],
    );
    let r = dir.join("Sandboxfile.yaml").to_str().unwrap().to_string();

    // the missing required base fails with the recipe field named
    let dir2 = env.project(
        "recipe2",
        &[("Sandboxfile.yaml", "from: ${BASE:?set BASE}\ntag: t\n")],
    );
    let r2 = dir2.join("Sandboxfile.yaml").to_str().unwrap().to_string();
    let out = env.run(&["build", "-f", &r2], &[]);
    assert_fail(&out, "required BASE without .env");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("BASE"), "{stderr}");

    // with .env the recipe builds the interpolated base into the given tag
    let out = env.run(&["build", "-f", &r], &[("FAKE_SSH_EXIT", "0")]);
    assert_success(&out, "build with .env");
    let calls = fs::read_to_string(env.tmp.join("fake").join("calls.log")).unwrap();
    assert!(
        calls.contains("clone ghcr.io/cirruslabs/ubuntu:latest envbuilt-img"),
        "{calls}"
    );

    // --tag overrides the (interpolated) recipe tag: a distinct image
    let out = env.run(
        &["build", "-f", &r, "--tag", "ovr-img"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&out, "--tag overrides the recipe tag");
    let calls = fs::read_to_string(env.tmp.join("fake").join("calls.log")).unwrap();
    assert!(
        calls.contains("clone ghcr.io/cirruslabs/ubuntu:latest ovr-img"),
        "{calls}"
    );
    env.kill_runners();
}

#[test]
fn locale_ru_switches_output_language() {
    let env = setup("locale");
    let out = env.run(&["init"], &[("VMCRATE_LOCALE", "ru")]);
    assert_success(&out, "init with the ru locale");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("бэкенд"), "{stdout}");
    assert!(stdout.contains("готово"), "{stdout}");
    // an unknown locale fails closed in the config layer
    let out = env.run(&["init"], &[("VMCRATE_LOCALE", "de")]);
    assert_fail(&out, "unknown locale");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("LOCALE='de'"), "{stderr}");
}

#[test]
fn init_fails_closed_when_backend_binary_is_missing() {
    let env = setup("initmissing");
    // the backend binary points nowhere: init must refuse loudly, not half-work
    let out = env.run(&["init"], &[("VMCRATE_TART_BIN", "/nonexistent-dir/tart")]);
    assert_fail(&out, "init without the backend binary");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Tart not found"), "{stderr}");
    // no SSH key was generated behind the failure
    assert!(
        !env.state_dir().join("id_ed25519_sandbox").exists(),
        "the key must not be created when the backend is missing"
    );
}

#[test]
fn every_command_refuses_a_missing_backend_binary() {
    let env = setup("nomissing");
    // one shared probe across the command surface: require_backend is the
    // single admission gate, so a missing binary fails everywhere the same way
    for args in [
        vec!["ps"],
        vec!["pull", "some:image"],
        vec!["create", "sandbox-x"],
        vec!["start", "sandbox-x"],
        vec!["stop", "sandbox-x"],
        vec!["rm", "sandbox-x", "-f"],
    ] {
        let out = env.run(&args, &[("VMCRATE_TART_BIN", "/nonexistent-dir/tart")]);
        let joined = args.join(" ");
        assert_fail(&out, &format!("{joined} without the backend"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Tart not found"), "{joined}: {stderr}");
    }
}

#[test]
fn create_warns_when_the_disk_size_cannot_be_set() {
    let env = setup("diskfail");
    // the fake refuses the disk resize: create survives with a named warning
    // (the VM keeps the base image size) — the error path must stay visible
    let out = env.run(
        &["create", env.vm.as_str(), "--disk", "80"],
        &[("FAKE_DISK_FAIL", "1")],
    );
    assert_success(&out, "create survives a failed disk resize");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "cannot set the disk size to 80GB for '{}'",
            env.vm
        )),
        "{stderr}"
    );
    assert!(stderr.contains("keeps the base image size"), "{stderr}");
    // the VM itself was created and is fully registered
    assert!(
        env.state_dir().join(format!("{}.conf", env.vm)).exists(),
        "the conf exists despite the failed resize"
    );
    let calls = env.calls_log();
    assert!(
        calls.contains(&format!("set {} --disk-size 80", env.vm)),
        "{calls}"
    );
}

#[test]
fn stack_is_no_longer_a_command() {
    // the compose->stack->compose round trip ended on docker conventions;
    // the abandoned name must fail loudly, not silently alias
    let env = setup("nostack");
    let out = env.run(&["stack", "up"], &[]);
    assert_fail(&out, "the abandoned stack name is not a command");
    let err = out_str(&out);
    assert!(err.contains("error:"), "{err}");
}

#[test]
fn logs_tails_the_run_log_and_reports_missing() {
    let env = setup("logs");
    // no log yet → a clear message, not a raw io error
    let missing = env.run(&["logs", env.vm.as_str()], &[]);
    assert_fail(&missing, "logs of a VM that never started");
    assert!(
        out_str(&missing).contains("no run log"),
        "{}",
        out_str(&missing)
    );

    env.run(&["create", env.vm.as_str()], &[]);
    let log = env.state_dir().join("logs").join(format!("{}.log", env.vm));
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    let body: String = (0..60).map(|i| format!("line {i}\n")).collect();
    fs::write(&log, &body).unwrap();
    let out = env.run(&["logs", env.vm.as_str()], &[]);
    assert_success(&out, "logs shows the tail");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("line 59"), "{stdout}");
    assert!(
        !stdout.contains("line 5\n"),
        "only the tail is shown: {stdout}"
    );
}

#[test]
fn restart_stops_and_starts_and_starts_a_stopped_vm() {
    let env = setup("restart");
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["start", env.vm.as_str()], &[]);

    // a running VM is stopped and started again, the pid/log pair is fresh
    let out = env.run(&["restart", env.vm.as_str()], &[]);
    assert_success(&out, "restart of a running VM");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("restarting"), "{stdout}");
    assert!(stdout.contains("stopping"), "{stdout}");
    assert!(stdout.contains("is running, IP:"), "{stdout}");
    let log = env.calls_log();
    assert!(log.contains("stop"), "{log}");
    assert!(log.matches("run ").count() >= 2, "started twice: {log}");

    // docker semantics: restarting a stopped VM just starts it
    let calls_before = env.calls_log().lines().count();
    env.run(&["stop", env.vm.as_str()], &[]);
    let baseline = env.calls_log().lines().count();
    assert!(
        baseline >= calls_before,
        "stop must append to the calls log"
    );
    let out = env.run(&["restart", env.vm.as_str()], &[]);
    assert_success(&out, "restart of a stopped VM");
    let after_stop = env.calls_log();
    let stop_count_after = after_stop.matches("stop").count();
    let baseline_count = env
        .calls_log()
        .lines()
        .take(baseline)
        .filter(|l| l.contains("stop"))
        .count();
    assert_eq!(
        stop_count_after, baseline_count,
        "no extra stop: {after_stop}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("is running, IP:"),
        "{}",
        out_str(&out)
    );
    env.kill_runners();
}

#[test]
fn compose_restart_bring_every_vm_back() {
    let env = setup("comprestart");
    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "settings:\n  prefix: rst-\nvm:\n  - name: a\n  - name: b\n",
    )
    .unwrap();
    let f = compose_file.to_str().unwrap().to_string();
    env.run(&["init"], &[]);
    let up = env.run(&["compose", "-f", &f, "up"], &[]);
    assert_success(&up, "compose up");
    let ps_raw = env.run(&["ps"], &[]);
    let ps0 = String::from_utf8_lossy(&ps_raw.stdout);
    assert!(
        ps0.lines().filter(|l| l.starts_with("rst-")).count() == 2,
        "both VMs present after up: {ps0}"
    );

    let out = env.run(&["compose", "-f", &f, "restart"], &[]);
    assert_success(&out, "compose restart");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.matches("перезапускаю").count() == 0, "en locale");
    assert!(stdout.matches("restarting").count() >= 2, "{stdout}");
    let ps = env.run(&["ps"], &[]);
    let ps_out = String::from_utf8_lossy(&ps.stdout);
    for vm in ["rst-a", "rst-b"] {
        let row = ps_out
            .lines()
            .find(|l| l.starts_with(vm))
            .unwrap_or_else(|| panic!("{vm} row missing: {ps_out}"));
        assert!(row.contains("RUNNING"), "{row}");
    }
    env.kill_runners();
}

#[cfg(target_os = "linux")]
#[test]
fn vetu_backend_full_lifecycle() {
    let env = setup("vetu");
    let vetu = [
        ("VMCRATE_BACKEND", "vetu"),
        ("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap()),
    ];
    env.run(&["init"], &vetu);
    let init_out = env.run(&["init"], &vetu);
    assert!(
        out_str(&init_out).contains("vetu 0.3-fake"),
        "{}",
        out_str(&init_out)
    );

    // create with a linux guest — the only kind vetu can run
    let create = env.run(
        &[
            "create",
            env.vm.as_str(),
            "--os",
            "linux",
            "--image",
            "ghcr.io/cirruslabs/ubuntu:latest",
        ],
        &vetu,
    );
    assert_success(&create, "vetu create linux guest");
    let log = env.calls_log();
    assert!(
        log.contains("clone ghcr.io/cirruslabs/ubuntu:latest"),
        "{log}"
    );

    // macos guests are refused before any state is created
    let macos = env.run(&["create", "v-mac", "--os", "macos"], &vetu);
    assert_fail(&macos, "vetu refuses macos guests");
    assert!(
        out_str(&macos).contains("runs Linux guests only"),
        "{}",
        out_str(&macos)
    );

    // unsupported mount settings fail before the backend is mutated
    let dir = env.project("proj", &[]);
    let mounted_name = "v-m".to_string();
    let created = env.run(
        &[
            "create",
            &mounted_name,
            "--os",
            "linux",
            "--image",
            "ghcr.io/cirruslabs/ubuntu:latest",
            "--mount",
            &format!("{}:work", dir.display()),
        ],
        &vetu,
    );
    assert_fail(&created, "vetu rejects mounts at create");
    assert!(
        out_str(&created).contains("does not support host directory mounts"),
        "{}",
        out_str(&created)
    );
    assert!(
        !env.calls_log().contains(&format!(
            "clone ghcr.io/cirruslabs/ubuntu:latest {mounted_name}"
        )),
        "unsupported create must not clone a VM: {}",
        env.calls_log()
    );

    let rosetta = env.run(
        &["create", "v-rosetta", "--os", "linux", "--rosetta"],
        &vetu,
    );
    assert_fail(&rosetta, "vetu rejects Rosetta before clone");
    assert!(out_str(&rosetta).contains("does not support Rosetta"));
    assert!(
        !env.calls_log()
            .contains("clone ghcr.io/cirruslabs/ubuntu:latest v-rosetta")
    );

    let compose_file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(
        &compose_file,
        "vm:\n  - name: peer-a\n    links: [peer-b]\n  - name: peer-b\n",
    )
    .unwrap();
    let compose = env.run(
        &["compose", "-f", compose_file.to_str().unwrap(), "up"],
        &vetu,
    );
    assert_fail(&compose, "vetu compose rejects managed guest networking");
    assert!(out_str(&compose).contains("requires both services to use Tart"));
    assert!(
        !env.calls_log()
            .contains("clone ghcr.io/cirruslabs/ubuntu:latest sandbox-peer-a")
    );

    // start: `vetu run` carries no flags, the cmdline is `vetu run <name>`
    let started = env.run(&["start", env.vm.as_str()], &vetu);
    assert_success(&started, "vetu start");
    let stdout = String::from_utf8_lossy(&started.stdout);
    assert!(stdout.contains("vetu run"), "{stdout}");
    assert!(stdout.contains("is running, IP:"), "{stdout}");
    assert!(
        !stdout.contains("--no-graphics"),
        "vetu has no graphics flags"
    );

    // ps sees the vetu VM via the same state machinery
    let all = env.run(&["ps"], &vetu);
    let ps_out = String::from_utf8_lossy(&all.stdout);
    let row = ps_out
        .lines()
        .find(|l| l.starts_with(env.vm.as_str()))
        .unwrap_or_else(|| panic!("row missing: {ps_out}"));
    assert!(row.contains("RUNNING"), "{row}");
    assert!(
        row.split_whitespace().any(|c| c == "vetu"),
        "ps must show the persisted vetu backend: {row}"
    );

    // stop and rm through the vetu shim
    env.run(&["stop", env.vm.as_str()], &vetu);
    let all = env.run(&["ps"], &vetu);
    let ps_stopped = String::from_utf8_lossy(&all.stdout).to_string();
    let row = ps_stopped
        .lines()
        .find(|l| l.starts_with(env.vm.as_str()))
        .unwrap_or_default();
    assert!(row.contains("stopped"), "{ps_stopped}");
    let rm = env.run(&["rm", env.vm.as_str(), "-f"], &vetu);
    assert_success(&rm, "vetu rm");
    assert!(
        env.calls_log().contains(&format!("delete {}", env.vm)),
        "{}",
        env.calls_log()
    );
    env.kill_runners();
}

/// M1.3: the micro backend (thin adapter over the pinned external `vmicro`
/// binary) — full CLI lifecycle through the fake vmicro shim. Unix-only
/// (the shim is a bash script); the vmicro binary itself is cross-platform,
/// so the test runs on the macOS gate, not only Linux.
#[cfg(unix)]
#[test]
fn micro_backend_full_lifecycle() {
    let env = setup("micro");
    let micro = [
        ("VMCRATE_BACKEND", "micro"),
        ("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap()),
    ];

    // init prints the pinned binary's version (contract: semver + sha256)
    let init = env.run(&["init"], &micro);
    assert_success(&init, "micro init");
    let out = out_str(&init);
    assert!(out.contains("vmicro 0.1.0-fake sha256-"), "{out}");

    // create from a local image path: the adapter only records the reference
    // (vmicro owns the disks — no CoW, no vmicro invocation at clone time)
    let image = env.tmp.join("base.img");
    fs::write(&image, b"IMAGE-BYTES").unwrap();
    let create = env.run(
        &[
            "create",
            env.vm.as_str(),
            "--os",
            "linux",
            "--image",
            image.to_str().unwrap(),
        ],
        &micro,
    );
    assert_success(&create, "micro create linux guest");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.contains("BACKEND=micro\n"), "{conf}");
    let instance = env.state_dir().join("micro").join(env.vm.as_str());
    let instance_meta = fs::read_to_string(instance.join("instance.conf")).unwrap();
    assert!(
        instance_meta.contains(&format!("IMAGE={}", image.display())),
        "{instance_meta}"
    );
    assert!(instance_meta.contains("CPU=4\n"), "{instance_meta}");
    assert!(
        instance_meta.contains("MEMORY_MB=4096\n"),
        "{instance_meta}"
    );
    assert!(
        instance_meta.contains("BINARY="),
        "the pinned binary is recorded: {instance_meta}"
    );
    assert!(
        !env.micro_calls_log().contains("spawn"),
        "create must not spawn anything: {}",
        env.micro_calls_log()
    );

    // macos guests are refused before any state is created
    let macos = env.run(
        &[
            "create",
            "v-mac",
            "--os",
            "macos",
            "--image",
            image.to_str().unwrap(),
        ],
        &micro,
    );
    assert_fail(&macos, "micro refuses macos guests");
    assert!(out_str(&macos).contains("runs Linux guests only"));

    // unsupported mount settings fail before any instance dir is created
    let dir = env.project("proj", &[]);
    let mounted = "v-m".to_string();
    let created = env.run(
        &[
            "create",
            &mounted,
            "--os",
            "linux",
            "--image",
            image.to_str().unwrap(),
            "--mount",
            &format!("{}:work", dir.display()),
        ],
        &micro,
    );
    assert_fail(&created, "micro rejects mounts at create");
    assert!(
        out_str(&created).contains("does not support host directory mounts"),
        "{}",
        out_str(&created)
    );
    assert!(
        !env.state_dir().join("micro").join("sandbox-v-m").exists(),
        "unsupported create must not leave an instance dir"
    );

    let rosetta = env.run(
        &[
            "create",
            "v-rosetta",
            "--os",
            "linux",
            "--image",
            image.to_str().unwrap(),
            "--rosetta",
        ],
        &micro,
    );
    assert_fail(&rosetta, "micro rejects Rosetta before clone");
    assert!(out_str(&rosetta).contains("does not support Rosetta"));

    // GUI start fails closed: the micro path is headless by contract
    let gui = env.run(&["start", "--gui", env.vm.as_str()], &micro);
    assert_fail(&gui, "micro rejects gui start");
    assert!(
        out_str(&gui).contains("does not support graphics windows"),
        "{}",
        out_str(&gui)
    );

    // MIC-2 sends `vmicro spawn` with no arguments and the JSON spec on stdin;
    // start honestly ends at the no-IP boundary (NIC-less by contract).
    let started = env.run(&["start", env.vm.as_str()], &micro);
    assert_fail(&started, "micro start reports the no-IP boundary");
    let start_out = out_str(&started);
    assert!(
        start_out.contains("vmicro spawn") && !start_out.contains("--name"),
        "{start_out}"
    );
    let calls = env.micro_calls_log();
    assert!(calls.lines().any(|line| line == "spawn"), "{calls}");
    assert!(
        !calls.lines().any(|line| line.starts_with("spawn ")),
        "MIC-2 spawn has no argv: {calls}"
    );
    // the spawn spec traveled on stdin, never argv
    assert!(
        !calls.contains("memory_mb"),
        "the spec must not leak into argv: {calls}"
    );
    let spec = env.micro_spawn_spec();
    let spec_value: serde_json::Value = serde_json::from_str(&spec).unwrap();
    assert_eq!(spec_value["name"], env.vm.as_str());
    assert_eq!(spec_value["image"], image.to_string_lossy().into_owned());
    assert_eq!(spec_value["cpu"], 4);
    assert_eq!(spec_value["memory_mb"], 4096);
    assert_eq!(
        spec_value["vsock_socket"].as_str().unwrap(),
        instance.join("rpc.sock").to_string_lossy()
    );
    assert_eq!(spec_value["vsock_port_id"], 1024);
    assert_eq!(
        spec_value["overlay"].as_str().unwrap(),
        instance.join("overlay.img").to_string_lossy()
    );
    let spec_object = spec_value.as_object().unwrap();
    let mut spec_keys: Vec<_> = spec_object.keys().map(String::as_str).collect();
    spec_keys.sort_unstable();
    assert_eq!(
        spec_keys,
        [
            "cpu",
            "image",
            "memory_mb",
            "name",
            "overlay",
            "vsock_port_id",
            "vsock_socket"
        ]
    );
    // MIC-2 passes the registry root in the child environment on every call.
    let state_dirs = fs::read_to_string(env.tmp.join("fake/vmicro-state-dirs.log")).unwrap();
    assert!(
        state_dirs
            .lines()
            .any(|line| line == instance.parent().unwrap().to_string_lossy()),
        "{state_dirs}"
    );

    // ps sees the VM RUNNING via `vmicro status`
    let all = env.run(&["ps"], &micro);
    let ps_out = String::from_utf8_lossy(&all.stdout).to_string();
    let row = ps_out
        .lines()
        .find(|l| l.starts_with(env.vm.as_str()))
        .unwrap_or_else(|| panic!("row missing: {}", out_str(&all)));
    assert!(row.contains("RUNNING"), "{ps_out}");
    assert!(
        row.split_whitespace().any(|c| c == "micro"),
        "ps must show the persisted micro backend: {ps_out}"
    );

    // MIC-4 uses the vmicro serial channel for exec and host→guest copy.
    let exec = env.run(
        &["exec", env.vm.as_str(), "--", "printf", "hello world"],
        &micro,
    );
    assert_success(&exec, "micro exec");
    assert!(
        env.micro_calls_log()
            .lines()
            .any(|line| { line == format!("exec --name {} -- printf hello world", env.vm) }),
        "{}",
        env.micro_calls_log()
    );
    let state_dirs = fs::read_to_string(env.tmp.join("fake/vmicro-state-dirs.log")).unwrap();
    assert!(
        state_dirs
            .lines()
            .all(|line| line == instance.parent().unwrap().to_string_lossy()),
        "{state_dirs}"
    );
    let exec_marker = fs::read_to_string(env.tmp.join("fake/vmicro-markers.log")).unwrap();
    assert!(exec_marker.contains(&format!("exec:--name {} -- printf hello world", env.vm)));

    let host_dir = env.tmp.join("upload.d");
    fs::create_dir_all(&host_dir).unwrap();
    let host_file = host_dir.join("upload.txt");
    fs::write(&host_file, b"payload").unwrap();
    let calls_before_file_cp = env.micro_calls_log();
    let file_copy = env.run(
        &[
            "cp",
            host_file.to_str().unwrap(),
            &format!("{}:/workspace/upload.txt", env.vm),
        ],
        &micro,
    );
    assert_fail(&file_copy, "micro file copy-in rejects file sources");
    let file_copy_error = out_str(&file_copy);
    assert!(
        file_copy_error.contains("micro guest paths outside /workspace are unsupported")
            && file_copy_error.contains("vmicro export-diff"),
        "{file_copy_error}"
    );
    // The running-state check precedes the destination refusal.
    let calls_after_file_cp = env.micro_calls_log();
    let calls_before_lines = calls_before_file_cp.lines().collect::<Vec<_>>();
    let calls_after_lines = calls_after_file_cp.lines().collect::<Vec<_>>();
    assert_eq!(calls_after_lines.len(), calls_before_lines.len() + 1);
    assert_eq!(
        &calls_after_lines[..calls_before_lines.len()],
        calls_before_lines.as_slice()
    );
    assert_eq!(
        calls_after_lines.last().copied(),
        Some(format!("status --name {}", env.vm).as_str())
    );

    let file_at_workspace = env.run(
        &[
            "cp",
            host_file.to_str().unwrap(),
            &format!("{}:/workspace", env.vm),
        ],
        &micro,
    );
    assert_fail(
        &file_at_workspace,
        "micro file copy-in rejects file sources",
    );
    let file_at_workspace_error = out_str(&file_at_workspace);
    assert!(
        file_at_workspace_error.contains("micro copy-in accepts directories only")
            && file_at_workspace_error.contains(&host_file.display().to_string())
            && file_at_workspace_error.contains("Wrap it in a directory"),
        "{file_at_workspace_error}"
    );

    let copied = env.run(
        &[
            "cp",
            host_dir.to_str().unwrap(),
            &format!("{}:/workspace", env.vm),
        ],
        &micro,
    );
    assert_success(&copied, "micro copy-in");
    assert!(
        env.micro_calls_log().lines().any(|line| {
            line == format!(
                "copy-in --name {} --src {} --dst /workspace",
                env.vm,
                host_dir.display()
            )
        }),
        "{}",
        env.micro_calls_log()
    );
    let failed_copy = env.run(
        &[
            "cp",
            host_dir.to_str().unwrap(),
            &format!("{}:/workspace", env.vm),
        ],
        &[
            micro[0],
            micro[1],
            ("FAKE_MICRO_COPY_EXIT", "126"),
            (
                "FAKE_MICRO_COPY_STDERR",
                "details before tail: --src rejected by child",
            ),
        ],
    );
    assert_fail(&failed_copy, "micro copy-in child failure surfaces stderr");
    let failed_copy_error = out_str(&failed_copy);
    assert!(
        failed_copy_error.contains("vmicro copy-in failed")
            && failed_copy_error.contains("--src rejected by child"),
        "{failed_copy_error}"
    );
    let pulled = env.run(
        &["cp", &format!("{}:/etc/passwd", env.vm), "out.txt"],
        &micro,
    );
    assert_fail(&pulled, "micro guest-to-host copy fails closed");
    assert!(
        out_str(&pulled).contains("vmicro export-diff"),
        "{}",
        out_str(&pulled)
    );

    // a generic vmicro failure surfaces in ps as an honest "unknown" state
    let broken_vars = [
        ("VMCRATE_BACKEND", "micro"),
        ("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap()),
        ("FAKE_MICRO_EXIT", "3"),
    ];
    let broken = env.run(&["ps"], &broken_vars);
    let broken_out = String::from_utf8_lossy(&broken.stdout).to_string();
    let row = broken_out
        .lines()
        .find(|l| l.starts_with(env.vm.as_str()))
        .unwrap_or_default();
    assert!(row.contains("unknown"), "{broken_out}");

    // guest access reports the control-channel contract, never an IP
    let ssh = env.run(&["ssh", env.vm.as_str()], &micro);
    assert_fail(&ssh, "micro ssh is control-channel only");
    assert!(
        out_str(&ssh).contains("control-channel transport only (no guest IP)"),
        "{}",
        out_str(&ssh)
    );

    // stop through `vmicro stop`, then rm removes the instance dir
    let stopped = env.run(&["stop", env.vm.as_str()], &micro);
    assert_success(&stopped, "micro stop");
    let all = env.run(&["ps"], &micro);
    let ps_stopped = String::from_utf8_lossy(&all.stdout).to_string();
    let row = ps_stopped
        .lines()
        .find(|l| l.starts_with(env.vm.as_str()))
        .unwrap_or_default();
    assert!(row.contains("stopped"), "{ps_stopped}");
    let rm = env.run(&["rm", env.vm.as_str(), "-f"], &micro);
    assert_success(&rm, "micro rm");
    assert!(
        !instance.exists(),
        "delete must remove the micro instance dir"
    );
    assert!(!env.state_dir().join(format!("{}.conf", env.vm)).exists());
    assert!(
        env.micro_calls_log()
            .contains(&format!("stop --name {}", env.vm))
    );
}

/// M1.4: the `--driver` axis. `create --driver micro` works without `--os`
/// (the micro driver implies a Linux guest — the M1.3 default-OS gap) and
/// persists `MODE=micro`; a consistent `--driver`+`--sandbox` pair persists
/// the profile's mode; a mismatched pair fails closed; `ps` renders the
/// MODE column from the persisted key with the `full` fallback for legacy
/// confs.
#[cfg(unix)]
#[test]
fn create_driver_micro_persists_mode_and_ps_shows_it() {
    let env = setup("driver-micro");
    // the process-wide backend stays tart: --driver is a per-VM override
    let micro = [
        ("VMCRATE_BACKEND", "tart"),
        ("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap()),
    ];
    let image = env.tmp.join("base-driver.img");
    fs::write(&image, b"IMAGE-BYTES").unwrap();

    // --driver micro alone: the Linux default OS comes from the driver
    // mapping (no --os flag), and the micro mode is persisted
    let created = env.run(
        &[
            "create",
            env.vm.as_str(),
            "--driver",
            "micro",
            "--image",
            image.to_str().unwrap(),
        ],
        &micro,
    );
    assert_success(&created, "create --driver micro without --os");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.contains("BACKEND=micro\n"), "{conf}");
    assert!(conf.lines().any(|line| line == "MODE=micro"), "{conf}");
    assert!(conf.contains("OS=linux"), "{conf}");

    // a consistent --driver + --sandbox pair: the profile's mode agrees
    // with the driver and is persisted
    let profiled = format!("{0}-prof", env.vm);
    let profiled_create = env.run(
        &[
            "create",
            &profiled,
            "--driver",
            "micro",
            "--sandbox",
            "micro-linux",
            "--image",
            image.to_str().unwrap(),
        ],
        &micro,
    );
    assert_success(
        &profiled_create,
        "create --driver micro --sandbox micro-linux",
    );
    let profiled_conf =
        fs::read_to_string(env.state_dir().join(format!("{profiled}.conf"))).unwrap();
    assert!(
        profiled_conf.lines().any(|line| line == "MODE=micro"),
        "{profiled_conf}"
    );

    // a mismatched driver/profile pair fails closed before any state exists
    let mismatch = env.run(
        &[
            "create",
            "v-mismatch",
            "--driver",
            "tart",
            "--sandbox",
            "micro-linux",
        ],
        &micro,
    );
    assert_fail(&mismatch, "--driver tart with the micro-linux sandbox");
    assert!(
        out_str(&mismatch).contains("does not match sandbox profile"),
        "{}",
        out_str(&mismatch)
    );
    assert!(
        !env.state_dir().join("sandbox-v-mismatch.conf").exists(),
        "a mismatched driver/profile pair must not create state"
    );

    // ps renders the persisted mode; a legacy conf without MODE= reads as
    // full (the pre-M1.4 fallback)
    fs::write(
        env.state_dir().join("legacy.conf"),
        "BACKEND=tart\nOS=macos\n",
    )
    .unwrap();
    let all = env.run(&["ps"], &micro);
    assert_success(&all, "ps with micro mode confs");
    let ps_out = String::from_utf8_lossy(&all.stdout).to_string();
    let cells = |name: &str| -> Vec<String> {
        ps_out
            .lines()
            .find(|line| line.starts_with(name))
            .unwrap_or_else(|| panic!("row for {name} missing: {ps_out}"))
            .split_whitespace()
            .map(str::to_string)
            .collect()
    };
    let driver_row = cells(&env.vm);
    assert!(
        driver_row.contains(&"micro".to_string()),
        "ps must show the micro mode: {ps_out}"
    );
    assert!(
        !driver_row.contains(&"full".to_string()),
        "the micro VM must not read as full: {ps_out}"
    );
    assert!(cells(&profiled).contains(&"micro".to_string()), "{ps_out}");
    assert!(
        cells("legacy").contains(&"full".to_string()),
        "the legacy conf must read as full: {ps_out}"
    );
    env.kill_runners();
}

/// M1.4: `--backend` is the deprecated alias of `--driver` — it still works
/// with the same values and warns exactly once per process (the journal
/// intent and the command dispatch both touch the backend axis; the
/// AtomicBool dedup collapses them into one notice).
#[cfg(unix)]
#[test]
fn create_backend_alias_warns_once_and_still_works() {
    let env = setup("alias-warn");
    let micro = [
        ("VMCRATE_BACKEND", "tart"),
        ("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap()),
    ];
    let image = env.tmp.join("base-alias.img");
    fs::write(&image, b"IMAGE-BYTES").unwrap();

    let created = env.run(
        &[
            "create",
            env.vm.as_str(),
            "--backend",
            "micro",
            "--image",
            image.to_str().unwrap(),
        ],
        &micro,
    );
    assert_success(&created, "create --backend micro (deprecated alias)");
    let stderr = String::from_utf8_lossy(&created.stderr);
    assert!(stderr.contains("deprecated"), "{stderr}");
    assert!(
        stderr.contains("--driver"),
        "the warning must point at --driver: {stderr}"
    );
    let warnings = stderr.lines().filter(|l| l.contains("deprecated")).count();
    assert_eq!(
        warnings, 1,
        "the alias warning must be emitted once: {stderr}"
    );
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.contains("BACKEND=micro\n"), "{conf}");
    assert!(conf.lines().any(|line| line == "MODE=micro"), "{conf}");

    // init --backend persists the selection exactly like --driver does
    let init = env.run(&["init", "--backend", "micro"], &micro);
    assert_success(&init, "init --backend micro (deprecated alias)");
    let init_stderr = String::from_utf8_lossy(&init.stderr);
    let init_warnings = init_stderr
        .lines()
        .filter(|line| line.contains("deprecated"))
        .count();
    assert_eq!(init_warnings, 1, "{init_stderr}");
    let config = fs::read_to_string(env.tmp.join("home/.config/vmcrate/config.toml")).unwrap();
    assert!(config.contains("backend = \"micro\""), "{config}");
    env.kill_runners();
}

/// M1.4: `--driver` and `--backend` are the same axis — passing both is a
/// parse-time conflict, never a silent precedence.
#[test]
fn create_driver_and_backend_flags_conflict() {
    let env = setup("driver-conflict");
    let both = env.run(
        &[
            "create",
            env.vm.as_str(),
            "--driver",
            "tart",
            "--backend",
            "vetu",
        ],
        &[],
    );
    assert_fail(&both, "create with both --driver and --backend");
    let err = String::from_utf8_lossy(&both.stderr);
    assert!(err.contains("--driver"), "{err}");
    assert!(err.contains("--backend"), "{err}");
    assert!(
        !env.state_dir().join(format!("{}.conf", env.vm)).exists(),
        "the conflicted create must not create state"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn create_backend_is_persisted_and_routes_later_commands() {
    let env = setup("per-vm-backend");
    let created = env.run(
        &["create", "micro", "--backend", "vetu"],
        &[("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap())],
    );
    assert_success(&created, "create with vetu backend");
    let conf = fs::read_to_string(env.state_dir().join("sandbox-micro.conf")).unwrap();
    assert!(conf.contains("BACKEND=vetu\n"), "{conf}");

    let cross_backend = env.run(
        &["create", "tart-clone", "--image", "sandbox-micro"],
        &[("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap())],
    );
    assert_fail(&cross_backend, "cross-backend local image clone");
    assert!(out_str(&cross_backend).contains("cross-backend cloning is unsupported"));

    // The process-wide config remains Tart; the per-VM metadata selects Vetu.
    let started = env.run(
        &["start", "micro"],
        &[("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap())],
    );
    assert_success(&started, "start persisted Vetu VM");
    assert!(
        out_str(&started).contains("vetu run"),
        "{}",
        out_str(&started)
    );
    let stopped = env.run(
        &["stop", "micro"],
        &[("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap())],
    );
    assert_success(&stopped, "stop persisted Vetu VM");
    let removed = env.run(
        &["rm", "micro", "-f"],
        &[("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap())],
    );
    assert_success(&removed, "remove persisted Vetu VM");
    assert!(!env.state_dir().join("sandbox-micro.conf").exists());
    env.kill_runners();
}

#[cfg(target_os = "linux")]
#[test]
fn vetu_restart_gui_is_refused() {
    let env = setup("vetugui");
    let vetu = [
        ("VMCRATE_BACKEND", "vetu"),
        ("VMCRATE_VETU_BIN", env.vetu_shim.to_str().unwrap()),
    ];
    env.run(&["create", env.vm.as_str(), "--os", "linux"], &vetu);
    env.run(&["start", env.vm.as_str()], &vetu);
    let out = env.run(&["restart", env.vm.as_str(), "--gui"], &vetu);
    assert_fail(&out, "vetu refuses the graphics window");
    assert!(
        out_str(&out).contains("does not support graphics windows"),
        "{}",
        out_str(&out)
    );
    env.kill_runners();
}

#[test]
fn short_names_round_trip_through_the_prefix() {
    // the user types `agent`; the VM is `sandbox-agent`; every later command
    // accepts the short name back, and the not-found error suggests the SHORT
    // name (the exact confusion from the field report: `start agent` erroring
    // about a `sandbox-agent` the user never created)
    let env = setup("shortname");
    let miss = env.run(&["start", "agent"], &[]);
    assert_fail(&miss, "start of an uncreated short-named VM");
    let err = String::from_utf8_lossy(&miss.stderr);
    assert!(err.contains("VM 'sandbox-agent' not found"), "{err}");
    assert!(
        err.contains("Create it first: vmcrate create agent"),
        "{err}"
    );
    assert!(err.contains("'sandbox-' prefix"), "{err}");

    let create = env.run(&["create", "agent"], &[]);
    assert_success(&create, "create with a short name");
    let out = out_str(&create);
    // the final name is announced up front, together with the base-image note
    assert!(out.contains("creating VM 'sandbox-agent'"), "{out}");
    assert!(out.contains("short name 'agent'"), "{out}");
    assert!(out.contains("base image"), "{out}");

    let start = env.run(&["start", "agent"], &[]);
    assert_success(&start, "start by the short name");
    let ps = env.run(&["ps"], &[]);
    assert!(out_str(&ps).contains("sandbox-agent"), "{}", out_str(&ps));
    let rm = env.run(&["rm", "agent", "-f"], &[]);
    assert_success(&rm, "rm by the short name");
    assert!(!env.state_dir().join("sandbox-agent.conf").exists());
    env.kill_runners();
}

#[test]
fn create_mount_force_bypasses_the_secret_deny() {
    // the inline :force flag is the create-time escape hatch — `mount add
    // --force` cannot run before the VM exists; the warn still fires
    let env = setup("cmforce");
    let proj = env.project("leaky", &[(".env", "TOKEN=secret\n")]);
    let spec = format!("{}:work:force", proj.display());
    let create = env.run(&["create", env.vm.as_str(), "--mount", &spec], &[]);
    assert_success(&create, "create --mount with :force");
    let err = String::from_utf8_lossy(&create.stderr);
    assert!(err.contains("WARNING"), "{err}");
    assert!(err.contains("would get access to them"), "{err}");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(mounts.contains("force"), "{mounts}");
    env.kill_runners();
}

#[test]
fn create_mounts_a_project_with_source_files_named_like_secrets() {
    // the vmcrate repo itself trips this: `src/secrets.rs` is program source,
    // so `--mount ./` must work — data formats (secrets.yaml) stay denied
    let env = setup("srcsecrets");
    let proj = env.project(
        "repo",
        &[("src/secrets.rs", "pub fn redact(s: &str) -> &str { s }\n")],
    );
    let create = env.run(
        &["create", env.vm.as_str(), "--mount", proj.to_str().unwrap()],
        &[],
    );
    assert_success(
        &create,
        "create --mount of a source tree with src/secrets.rs",
    );
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(mounts.contains("repo"), "{mounts}");
    env.kill_runners();
}

#[test]
fn rm_and_stop_of_an_unknown_vm_fail_honestly() {
    // before this guard, `rm ghost -f` reported success for a VM that never
    // existed (docker rm errors instead)
    let env = setup("rmunknown");
    let rm = env.run(&["rm", "ghost", "-f"], &[]);
    assert_fail(&rm, "rm of an unknown VM");
    assert!(
        String::from_utf8_lossy(&rm.stderr).contains("VM 'sandbox-ghost' not found"),
        "{}",
        out_str(&rm)
    );
    let stop = env.run(&["stop", "ghost"], &[]);
    assert_fail(&stop, "stop of an unknown VM");
    assert!(
        String::from_utf8_lossy(&stop.stderr).contains("not found"),
        "{}",
        out_str(&stop)
    );
    // a VM known to the backend but without our metadata (created outside
    // vmcrate) stays manageable — the guard only rejects unknown-unknowns
    let names = env.tmp.join("fake").join("names");
    fs::write(&names, "sandbox-foreign\n").unwrap();
    let rm_foreign = env.run(&["rm", "sandbox-foreign", "-f"], &[]);
    assert_success(&rm_foreign, "rm of a backend-known foreign VM");
    env.kill_runners();
}

#[test]
fn rm_warns_when_the_vm_is_a_base_image() {
    // deleting a clone source never breaks existing clones (tart clones are
    // independent CoW copies) — but the user must know new clones need it
    let env = setup("basedep");
    env.run(&["create", env.vm.as_str()], &[]);
    let out = env.run(&["create", "child", "--image", env.vm.as_str()], &[]);
    assert_success(&out, "create a clone from the local base");
    let rm = env.run(&["rm", env.vm.as_str(), "-f"], &[]);
    assert_success(&rm, "rm the base with --force");
    let err = String::from_utf8_lossy(&rm.stderr);
    assert!(err.contains("sandbox-child"), "{err}");
    assert!(err.contains("base image"), "{err}");
    env.kill_runners();
}

#[test]
fn failed_vm_delete_keeps_metadata_and_pinned_host_key() {
    let env = setup("rm-delete-failure");
    let create = env.run(&["create", env.vm.as_str()], &[]);
    assert_success(&create, "create VM for failed delete");
    let known_hosts = env.state_dir().join("ssh_known_hosts");
    let pin = format!("{} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey\n", env.vm);
    fs::write(&known_hosts, &pin).unwrap();

    let removed = env.run(&["rm", env.vm.as_str(), "-f"], &[("FAKE_DELETE_FAIL", "1")]);
    assert_fail(&removed, "remove when backend delete fails");
    assert!(env.state_dir().join(format!("{}.conf", env.vm)).is_file());
    assert_eq!(fs::read_to_string(known_hosts).unwrap(), pin);
}

/// The provider configuration every oauth test needs (endpoints are fake —
/// the fake curl answers instead of the network).
fn oauth_provider_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("VMCRATE_OAUTH_TESTIDP_CLIENT_ID", "cid-123"),
        (
            "VMCRATE_OAUTH_TESTIDP_AUTH_URL",
            "https://idp.test/authorize",
        ),
        ("VMCRATE_OAUTH_TESTIDP_TOKEN_URL", "https://idp.test/token"),
        ("VMCRATE_OAUTH_TESTIDP_SCOPES", "repo, read:org"),
        ("VMCRATE_OAUTH_WAIT_SECONDS", "10"),
    ]
}

#[test]
fn oauth_login_prints_the_authorize_url_with_pkce() {
    let env = setup("oauthlogin");
    env.run(&["create", env.vm.as_str()], &[]);
    // login blocks on the loopback redirect — spawn it and read the URL it prints
    let mut child = env.spawn(
        &["oauth", env.vm.as_str(), "login", "testidp"],
        &oauth_provider_env(),
    );
    let out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut auth_url = String::new();
    for line in out.lines() {
        let l = line.unwrap();
        if let Some(pos) = l.find("https://idp.test/authorize?") {
            auth_url = l[pos..].trim().to_string();
            break;
        }
    }
    assert!(!auth_url.is_empty(), "the authorize URL must be printed");
    // PKCE + state + redirect_uri (ephemeral port) all travel in the URL
    assert!(
        auth_url.starts_with("https://idp.test/authorize?"),
        "{auth_url}"
    );
    assert!(auth_url.contains("response_type=code"), "{auth_url}");
    assert!(auth_url.contains("client_id=cid-123"), "{auth_url}");
    assert!(auth_url.contains("code_challenge="), "{auth_url}");
    assert!(
        auth_url.contains("code_challenge_method=S256"),
        "{auth_url}"
    );
    assert!(auth_url.contains("state="), "{auth_url}");
    // the redirect_uri carries the loopback port the server listens on
    let redirect = auth_url.split("redirect_uri=").nth(1).unwrap();
    let redirect = redirect.split('&').next().unwrap();
    let redirect = redirect
        .replace("%3A", ":")
        .replace("%2F", "/")
        .replace("%3F", "?");
    let port: u16 = redirect
        .split(':')
        .nth(2)
        .and_then(|p| p.split('/').next())
        .and_then(|p| p.parse().ok())
        .expect("the redirect_uri carries the ephemeral port");
    assert!(port > 1024, "ephemeral port: {port}");
    // nothing was stored yet — the OAuth callback never arrived
    let f = env
        .state_dir()
        .join(format!("oauth/{}/testidp.json", env.vm));
    assert!(!f.exists(), "no token before the OAuth callback");
    // kill the login flow (it is still waiting in wait_for_code)
    let _ = child.kill();
    let _ = child.wait();
    env.kill_runners();
}

#[test]
fn oauth_push_delivers_only_the_access_token_and_refreshes() {
    let env = setup("oauthpush");
    env.run(&["create", env.vm.as_str()], &[]);
    // seed the store with an EXPIRED authorization — push must refresh first
    let dir = env.state_dir().join(format!("oauth/{}", env.vm));
    fs::create_dir_all(&dir).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    fs::write(
        dir.join("testidp.json"),
        format!(
            r#"{{"access_token":"OLD","refresh_token":"R-123","scopes":"repo","obtained_at":{},"expires_at":{}}}"#,
            now - 7200,
            now - 3600
        ),
    )
    .unwrap();
    env.run(&["start", env.vm.as_str()], &[]);
    let mut extra = oauth_provider_env();
    extra.push((
        "FAKE_CURL_BODY",
        r#"{"access_token":"NEW_TOKEN","expires_in":600}"#,
    ));
    // the fake guest accepts ssh/scp commands (the delivery channel is the
    // same one `secret push` uses)
    extra.push(("FAKE_SSH_EXIT", "0"));
    extra.push(("FAKE_SCP_EXIT", "0"));
    let push = env.run(&["oauth", env.vm.as_str(), "push", "testidp"], &extra);
    assert_success(&push, "oauth push with refresh");
    let out = out_str(&push);
    // the delivered value never appears in the output
    assert!(!out.contains("NEW_TOKEN"), "{out}");
    assert!(out.contains("OAUTH_TESTIDP_TOKEN"), "{out}");
    assert!(
        out.contains("the refresh token never left the host"),
        "{out}"
    );
    // the refresh exchange used the stored refresh token via stdin (not argv)
    let body = env.curl_body();
    assert!(body.contains("grant_type=refresh_token"), "{body}");
    assert!(body.contains("refresh_token=R-123"), "{body}");
    assert!(
        !env.curl_log().contains("R-123"),
        "argv must not carry the refresh token: {}",
        env.curl_log()
    );
    // the guest received the access token as a regular secret (scp + chmod 600)
    assert!(
        env.scp_log().contains("OAUTH_TESTIDP_TOKEN"),
        "{}",
        env.scp_log()
    );
    let ssh = fs::read_to_string(env.tmp.join("fake/ssh.log")).unwrap_or_default();
    assert!(ssh.contains("mkdir -p ~/vmcrate-secrets"), "{ssh}");
    assert!(
        ssh.contains("chmod 600 ~/vmcrate-secrets/OAUTH_TESTIDP_TOKEN"),
        "{ssh}"
    );
    let secrets = env.run(&["secret", env.vm.as_str(), "list"], &[]);
    assert!(
        out_str(&secrets).contains("OAUTH_TESTIDP_TOKEN"),
        "{}",
        out_str(&secrets)
    );
    // the refreshed expiry is visible in list
    let list = env.run(&["oauth", env.vm.as_str(), "list"], &extra);
    assert!(out_str(&list).contains("in "), "{}", out_str(&list));
    // wipe removes the delivered token from the guest and the host
    let wipe = env.run(&["oauth", env.vm.as_str(), "wipe", "testidp"], &extra);
    assert_success(&wipe, "oauth wipe");
    let ssh = fs::read_to_string(env.tmp.join("fake/ssh.log")).unwrap_or_default();
    assert!(
        ssh.contains("rm -f ~/vmcrate-secrets/OAUTH_TESTIDP_TOKEN"),
        "{ssh}"
    );
    let secrets = env.run(&["secret", env.vm.as_str(), "list"], &[]);
    assert!(
        out_str(&secrets).contains("no secrets stored"),
        "{}",
        out_str(&secrets)
    );
    env.kill_runners();
}

#[test]
fn oauth_requires_configuration_and_authorization() {
    let env = setup("oauthnone");
    env.run(&["create", env.vm.as_str()], &[]);
    // an unconfigured provider fails with the exact TOML section to add
    let out = env.run(&["oauth", env.vm.as_str(), "push", "github"], &[]);
    assert_fail(&out, "push of an unconfigured provider");
    assert!(
        out_str(&out).contains("is not configured"),
        "{}",
        out_str(&out)
    );
    assert!(
        out_str(&out).contains("[oauth_github]"),
        "{}",
        out_str(&out)
    );
    // a configured but unauthorized VM fails with the login hint
    let push = env.run(
        &["oauth", env.vm.as_str(), "push", "testidp"],
        &oauth_provider_env(),
    );
    assert_fail(&push, "push without an authorization");
    assert!(
        out_str(&push).contains("authorize first"),
        "{}",
        out_str(&push)
    );
    // hostile provider names never become file names
    let out = env.run(
        &["oauth", env.vm.as_str(), "login", "../evil"],
        &oauth_provider_env(),
    );
    assert_fail(&out, "login with a hostile provider name");
    assert!(out_str(&out).contains("provider name"), "{}", out_str(&out));
    // an unknown provider without a catalog entry asks for its endpoints
    let out = env.run(
        &["oauth", env.vm.as_str(), "login", "selfhosted"],
        &[("VMCRATE_OAUTH_SELFHOSTED_CLIENT_ID", "cid")],
    );
    assert_fail(&out, "login of a provider without endpoints");
    assert!(out_str(&out).contains("AUTH_URL"), "{}", out_str(&out));
    // the github catalog fills the endpoints in — only client_id is required
    let env2 = setup("oauthgithub");
    env2.run(&["create", env2.vm.as_str()], &[]);
    let out = env2.run(
        &["oauth", env2.vm.as_str(), "push", "github"],
        &[("VMCRATE_OAUTH_GITHUB_CLIENT_ID", "cid")],
    );
    assert_fail(&out, "push of a configured-but-unauthorized github");
    assert!(
        out_str(&out).contains("authorize first"),
        "{}",
        out_str(&out)
    );
    env.kill_runners();
    env2.kill_runners();
}

#[test]
fn oauth_token_store_is_never_mountable() {
    let env = setup("oauthdenied");
    env.run(&["create", env.vm.as_str()], &[]);
    let target = env.state_dir().join("oauth").join(env.vm.as_str());
    fs::create_dir_all(&target).unwrap();
    // even --force cannot override this hard rule (same class as the secrets
    // storage): refresh tokens must never travel into the guest
    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            target.to_str().unwrap(),
            "--force",
        ],
        &[],
    );
    assert_fail(&add, "mount of the oauth token store");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("OAuth token store"), "{err}");
    assert!(err.contains("forbidden by the security policy"), "{err}");
    env.kill_runners();
}
