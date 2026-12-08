//! tartctl integration tests against a fake `tart` (a bash shim).
//!
//! Covers the full create → up → list → stop → destroy cycle, the security
//! policies (deny/warn/force), system zones, gui/headless switching, the disk
//! and rosetta options, ssh-config sync and sanitized mounts. The real tart
//! never runs — every call goes to the shim via TART_BIN.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Env {
    tmp: PathBuf,
    shim: PathBuf,
    /// A unique VM name per test — parallel tests must not see each other's
    /// processes in ps (vm_run_mode matches by name).
    vm: String,
}

/// The fake tart: logs every call into calls.log and keeps the VM state in files.
const SHIM: &str = r#"#!/bin/bash
# Fake tart for the tartctl integration tests.
FAKE="${TARTCTL_FAKE_DIR:?}"
LOG="$FAKE/calls.log"
printf '%s\n' "$*" >> "$LOG"
cmd="$1"; shift 2>/dev/null
names="$FAKE/names"
state_of() { if [ -f "$FAKE/state.$1" ]; then cat "$FAKE/state.$1"; else echo stopped; fi; }
case "$cmd" in
  --version|-v) echo "tart 2.42-fake"; exit 0 ;;
  list)
    if [ "${1:-}" = "--quiet" ]; then [ -f "$names" ] && cat "$names"; exit 0; fi
    echo "Source Name Disk Size Accessed State"
    [ -f "$names" ] || exit 0
    while IFS= read -r n; do
      [ -n "$n" ] || continue
      printf 'local  %s  4  4096MB  60GB  %s\n' "$n" "$(state_of "$n")"
    done < "$names"
    exit 0 ;;
  ip)
    s=$(state_of "$1"); [ "$s" = "running" ] && echo "192.168.64.2"
    exit 0 ;;
  pull) exit 0 ;;
  clone) echo "$2" >> "$names"; echo stopped > "$FAKE/state.$2"; exit 0 ;;
  set) exit 0 ;;
  run)
    last=""; for a in "$@"; do last="$a"; done
    n="$last"
    echo running > "$FAKE/state.$n"
    flags="gui"
    for a in "$@"; do [ "$a" = "--no-graphics" ] && flags="--no-graphics"; done
    nohup "$FAKE/tart run/runner" "$flags" 20 "$n" >/dev/null 2>&1 &
    exit 0 ;;
  stop)
    echo stopped > "$FAKE/state.$1"
    pkill -f "$FAKE/tart run/runner" 2>/dev/null
    exit 0 ;;
  delete)
    if [ -f "$names" ]; then
      grep -v "^$1$" "$names" > "$names.tmp" 2>/dev/null
      mv "$names.tmp" "$names"
    fi
    rm -f "$FAKE/state.$1"
    exit 0 ;;
  *) echo "fake tart: unknown command: $cmd" >&2; exit 1 ;;
esac
"#;

/// The "live tart run process": the cmdline must contain "tart run" and end
/// with the VM name — vm_run_mode finds the mode via ps, like the bash version.
const RUNNER: &str =
    "#!/bin/bash\n# args: <mode-flag> <seconds> <name>; keeps the process alive\nsleep \"$2\"\n";

/// The fake rsync: performs -a/--delete itself (rm -rf + re-copy),
/// --exclude PATH excludes the exact match and its subtree; files are copied
/// one by one (dirs via mkdir) so exclusions cannot leak through a wholesale
/// parent-directory copy.
const RSYNC: &str = r#"#!/bin/bash
[ -n "${RSYNC_FAIL:-}" ] && { echo "rsync: simulated failure" >&2; exit "${RSYNC_FAIL}"; }
excludes=(); rest=()
while [ $# -gt 0 ]; do
  case "$1" in
    --exclude) excludes+=("${2#/}"); shift 2 ;;
    -*) shift ;;
    *) rest+=("$1"); shift ;;
  esac
done
src="${rest[0]}"; dst="${rest[1]}"
src="${src%/}"
rm -rf "$dst"; mkdir -p "$dst"
while IFS= read -r -d '' rel; do
  rel="${rel#./}"
  skip=""
  for e in "${excludes[@]}"; do
    case "$rel" in "$e"|"$e"/*) skip=1; break ;; esac
  done
  [ -n "$skip" ] && continue
  if [ -d "$src/$rel" ]; then
    mkdir -p "$dst/$rel"
  else
    mkdir -p "$dst/$(dirname "$rel")"
    cp "$src/$rel" "$dst/$rel"
  fi
done < <(cd "$src" && find . -mindepth 1 -print0)
exit 0
"#;

fn setup(tag: &str) -> Env {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    // IMPORTANT: never std::env::temp_dir() — on macOS it is /var/folders →
    // /private/var → a system zone that the mount policy forbids.
    let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let tmp = PathBuf::from(base)
        .join("Dev")
        .join(format!(".tartctl-test-{}-{tag}-{n}", std::process::id()));
    fs::create_dir_all(tmp.join("home")).unwrap();
    fs::create_dir_all(tmp.join("state")).unwrap();
    let fake = tmp.join("fake");
    fs::create_dir_all(fake.join("tart run")).unwrap();
    let fakebin = tmp.join("fakebin");
    fs::create_dir_all(&fakebin).unwrap();
    // ssh always behaves as "key not installed" — deterministic, no real network;
    // every invocation is logged so tests can assert the exact ssh arguments
    let ssh = fakebin.join("ssh");
    fs::write(
        &ssh,
        "#!/bin/bash\nprintf 'ssh %s\\n' \"$*\" >> \"${TARTCTL_FAKE_DIR:?}/ssh.log\"\nexit \"${FAKE_SSH_EXIT:-1}\"\n",
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    // fake expect: consumes the script from stdin, the exit code is configurable
    let expect = fakebin.join("expect");
    fs::write(
        &expect,
        "#!/bin/bash\ncat >/dev/null\nexit \"${FAKE_EXPECT_EXIT:-0}\"\n",
    )
    .unwrap();
    fs::set_permissions(&expect, fs::Permissions::from_mode(0o755)).unwrap();
    let rsync = fakebin.join("rsync");
    fs::write(&rsync, RSYNC).unwrap();
    fs::set_permissions(&rsync, fs::Permissions::from_mode(0o755)).unwrap();
    let shim = fake.join("tart");
    fs::write(&shim, SHIM).unwrap();
    fs::write(fake.join("tart run/runner"), RUNNER).unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(
        fake.join("tart run/runner"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let vm = format!("sandbox-dev{n}");
    Env { tmp, shim, vm }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.kill_runners();
        let _ = fs::remove_dir_all(&self.tmp);
    }
}

impl Env {
    fn state_dir(&self) -> PathBuf {
        self.tmp.join("state")
    }

    /// Run tartctl with an environment isolated to this test.
    fn run(&self, args: &[&str], extra: &[(&str, &str)]) -> Output {
        self.run_with(args, extra, None)
    }

    fn run_with(&self, args: &[&str], extra: &[(&str, &str)], stdin: Option<Stdio>) -> Output {
        self.run_with_stdin(args, extra, stdin, None)
    }

    /// Variant with text on stdin (the destroy confirmation).
    fn run_stdin_text(&self, args: &[&str], input: &str) -> Output {
        self.run_with_stdin(args, &[], None, Some(input.to_string()))
    }

    fn run_with_stdin(
        &self,
        args: &[&str],
        extra: &[(&str, &str)],
        stdin: Option<Stdio>,
        text: Option<String>,
    ) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tartctl"));
        cmd.args(args)
            .env("HOME", self.tmp.join("home"))
            .env("SANDBOX_STATE_DIR", self.state_dir())
            .env("TART_BIN", &self.shim)
            .env("TARTCTL_FAKE_DIR", self.tmp.join("fake"))
            .env("ALLOWED_MOUNT_ROOTS", &self.tmp)
            .env("IP_WAIT_SECONDS", "10")
            // fakebin first: it overrides ssh (and nothing else)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.tmp.join("fakebin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            );
        for (k, v) in extra {
            cmd.env(k, v);
        }
        match (text, stdin) {
            (Some(t), _) => {
                // feed the text via a temp file — more reliable than piped
                let f = self.tmp.join("stdin.txt");
                fs::write(&f, t).unwrap();
                cmd.stdin(std::fs::File::open(&f).unwrap());
            }
            (None, Some(s)) => {
                cmd.stdin(s);
            }
            (None, None) => {
                cmd.stdin(Stdio::null());
            }
        }
        cmd.output().expect("tartctl invocation")
    }

    fn calls_log(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/calls.log")).unwrap_or_default()
    }

    fn run_lines(&self) -> Vec<String> {
        self.calls_log()
            .lines()
            .filter(|l| l.starts_with("run "))
            .map(str::to_string)
            .collect()
    }

    /// Kill the "running" fake VMs of this test.
    fn kill_runners(&self) {
        let _ = Command::new("pkill")
            .arg("-f")
            .arg(format!(
                "{}/tart run/runner",
                self.tmp.join("fake").display()
            ))
            .output();
    }

    fn project(&self, tag: &str, files: &[(&str, &str)]) -> PathBuf {
        let p = self.tmp.join(tag);
        fs::create_dir_all(&p).unwrap();
        for (name, content) in files {
            let f = p.join(name);
            if let Some(parent) = f.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&f, content).unwrap();
        }
        p
    }

    fn mounts_file(&self, vm: &str) -> PathBuf {
        self.state_dir().join(format!("{vm}.mounts"))
    }
}

fn out_str(o: &Output) -> String {
    format!(
        "exit={}\n--stdout--\n{}--stderr--\n{}",
        o.status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".into()),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn assert_success(o: &Output, ctx: &str) {
    assert!(o.status.success(), "{ctx} must succeed:\n{}", out_str(o));
}

fn assert_fail(o: &Output, ctx: &str) {
    assert!(!o.status.success(), "{ctx} must fail:\n{}", out_str(o));
}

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

    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "up");
    let up_out = String::from_utf8_lossy(&up.stdout);
    assert!(up_out.contains("is running, IP: 192.168.64.2"), "{up_out}");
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

    let list = env.run(&["list"], &[]);
    assert_success(&list, "list");
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.contains("NAME"), "{list_out}");
    assert!(list_out.contains(&env.vm), "{list_out}");
    assert!(list_out.contains("RUNNING"), "{list_out}");
    assert!(list_out.contains("192.168.64.2"), "{list_out}");

    let stop = env.run(&["stop", env.vm.as_str()], &[]);
    assert_success(&stop, "stop");
    assert!(String::from_utf8_lossy(&stop.stdout).contains("stopped"));
    assert!(
        !env.state_dir().join(format!("{}.pid", env.vm)).exists(),
        "the pid file is gone"
    );

    let destroy = env.run(&["destroy", env.vm.as_str(), "-f"], &[]);
    assert_success(&destroy, "destroy -f");
    assert!(String::from_utf8_lossy(&destroy.stdout).contains("deleted"));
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
        &[("SECRET_POLICY", "warn")],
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
    // /tmp canonicalizes to /private/tmp on macOS — the /private system zone
    let add = env.run(&["mount", env.vm.as_str(), "add", "/tmp"], &[]);
    assert_fail(&add, "mount add /tmp");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("system zone"), "{err}");
    assert!(err.contains("forbidden by the security policy"), "{err}");
    // even --force does not help
    let add_force = env.run(&["mount", env.vm.as_str(), "add", "/tmp", "--force"], &[]);
    assert_fail(&add_force, "mount add /tmp --force");
    let home = env.tmp.join("home");
    let add_home = env.run(
        &["mount", env.vm.as_str(), "add", home.to_str().unwrap()],
        &[],
    );
    assert_fail(&add_home, "mount add $HOME");
    env.kill_runners();
}

#[test]
fn up_twice_fails() {
    let env = setup("up2");
    env.run(&["create", env.vm.as_str()], &[]);
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "the first up");
    let again = env.run(&["up", env.vm.as_str()], &[]);
    assert_fail(&again, "the second up");
    assert!(String::from_utf8_lossy(&again.stderr).contains("is already running"));
    env.kill_runners();
}

#[test]
fn gui_headless_restart_cycle() {
    let env = setup("mode");
    env.run(&["create", env.vm.as_str()], &[]);
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "up headless");

    // headless → gui: a restart without --no-graphics
    let gui = env.run(&["gui", env.vm.as_str()], &[]);
    assert_success(&gui, "gui");
    let gui_out = String::from_utf8_lossy(&gui.stdout);
    assert!(gui_out.contains("restarting with graphics"), "{gui_out}");
    let run_lines = env.run_lines();
    assert!(run_lines.len() >= 2, "{run_lines:?}");
    assert!(
        !run_lines.last().unwrap().contains("--no-graphics"),
        "{run_lines:?}"
    );

    // gui → headless: a restart with --no-graphics
    let headless = env.run(&["headless", env.vm.as_str()], &[]);
    assert_success(&headless, "headless");
    let run_lines = env.run_lines();
    assert!(
        run_lines.last().unwrap().contains("--no-graphics"),
        "{run_lines:?}"
    );

    // headless when already headless — a no-op
    let n_runs = env.run_lines().len();
    let headless2 = env.run(&["headless", env.vm.as_str()], &[]);
    assert_success(&headless2, "headless when already headless");
    assert!(String::from_utf8_lossy(&headless2.stdout).contains("is already running headless"));
    assert_eq!(env.run_lines().len(), n_runs, "no restarts expected");

    // back to gui, then gui when already gui — a no-op
    let gui_again = env.run(&["gui", env.vm.as_str()], &[]);
    assert_success(&gui_again, "gui after headless");
    let n_runs = env.run_lines().len();
    let gui2 = env.run(&["gui", env.vm.as_str()], &[]);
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
    let deny = env.run(&["destroy", env.vm.as_str()], &[]);
    assert_success(&deny, "destroy without confirmation");
    assert!(String::from_utf8_lossy(&deny.stdout).contains("cancelled"));
    assert!(
        env.state_dir().join(format!("{}.conf", env.vm)).exists(),
        "the VM must survive"
    );
    // stdin "y" means delete
    let yes = env.run_stdin_text(&["destroy", env.vm.as_str()], "y\n");
    assert_success(&yes, "destroy with confirmation");
    assert!(!env.state_dir().join(format!("{}.conf", env.vm)).exists());
    env.kill_runners();
}

#[test]
fn missing_vm_errors() {
    let env = setup("missing");
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_fail(&up, "up of a missing VM");
    let up_err = String::from_utf8_lossy(&up.stderr);
    assert!(
        up_err.contains(&format!("VM '{}' not found", env.vm)),
        "{up_err}"
    );
    assert!(
        up_err.contains(&format!("Create it first: tartctl create {}", env.vm)),
        "{up_err}"
    );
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
    assert!(String::from_utf8_lossy(&pull.stderr).contains("usage: tartctl pull"));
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

    let list = env.run(&["mount", env.vm.as_str(), "list"], &[]);
    assert_success(&list, "mount list");
    let list_out = String::from_utf8_lossy(&list.stdout);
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
    let create2 = env.run(&["create", vm2.as_str()], &[("DEFAULT_DISK_GB", "80")]);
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
fn create_rosetta_linux_only() {
    let env = setup("rosetta");
    let create = env.run(
        &["create", env.vm.as_str(), "--os", "linux", "--rosetta"],
        &[],
    );
    assert_success(&create, "create linux --rosetta");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.contains("ROSETTA=yes"), "{conf}");
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "up linux");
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
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "up");
    let up_out = String::from_utf8_lossy(&up.stdout);
    assert!(up_out.contains("updated"), "{up_out}");

    let conf_path = env.tmp.join("home/.ssh/config");
    let s = fs::read_to_string(&conf_path).unwrap();
    assert!(s.contains("# BEGIN tartctl-managed"), "{s}");
    assert!(s.contains(&format!("Host {}", env.vm)), "{s}");
    assert!(s.contains("HostName 192.168.64.2"), "{s}");
    assert!(s.contains("User admin"), "{s}");
    assert!(s.contains("IdentityFile"), "{s}");
    assert_eq!(s.matches("# BEGIN tartctl-managed").count(), 1, "{s}");

    // a repeated up (after stop) does not duplicate the block
    env.run(&["stop", env.vm.as_str()], &[]);
    let up2 = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up2, "a repeated up");
    let s2 = fs::read_to_string(&conf_path).unwrap();
    assert_eq!(s2.matches("# BEGIN tartctl-managed").count(), 1, "{s2}");
    assert!(s2.contains("HostName 192.168.64.2"), "{s2}");

    // destroy removes the entry together with the block
    env.run(&["destroy", env.vm.as_str(), "-f"], &[]);
    let s3 = fs::read_to_string(&conf_path).unwrap();
    assert!(!s3.contains("# BEGIN tartctl-managed"), "{s3}");
    assert!(!s3.contains(&format!("Host {}", env.vm)), "{s3}");
    env.kill_runners();
}

#[test]
fn ssh_config_sync_can_be_disabled() {
    let env = setup("sshoff");
    env.run(&["create", env.vm.as_str()], &[]);
    let up = env.run(&["up", env.vm.as_str()], &[("SSH_CONFIG_SYNC", "no")]);
    assert_success(&up, "up with SSH_CONFIG_SYNC=no");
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
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "up");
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
fn keyinstall_uses_expect_and_reports_result() {
    let env = setup("keyinstall");
    env.run(&["create", env.vm.as_str()], &[]);
    env.run(&["up", env.vm.as_str()], &[]);
    // keyinstall requires the public key (normally produced by init)
    fs::write(
        env.state_dir().join("id_ed25519_sandbox.pub"),
        "ssh-ed25519 AAA-fake-key tart-sandbox\n",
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
    env.run(&["up", env.vm.as_str()], &[]);

    let exec = env.run(
        &["exec", env.vm.as_str(), "uname", "-m"],
        &[("FAKE_SSH_EXIT", "0")],
    );
    assert_success(&exec, "exec ok");
    let log = fs::read_to_string(env.tmp.join("fake/ssh.log")).unwrap();
    assert!(log.contains("BatchMode=yes"), "{log}");
    assert!(log.contains("admin@192.168.64.2"), "{log}");
    assert!(log.contains("uname -m"), "{log}");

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
    let up = env.run(&["up", env.vm.as_str()], &[("RSYNC_FAIL", "1")]);
    assert_fail(&up, "up with a failing rsync");
    assert!(
        String::from_utf8_lossy(&up.stderr).contains("rsync"),
        "{}",
        out_str(&up)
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
    let cfg_dir = env.tmp.join("home/.config/tartctl");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("config.toml"),
        "default_disk_gb = 77\nssh_config_sync = false\n",
    )
    .unwrap();

    let create = env.run(&["create", env.vm.as_str()], &[]);
    assert_success(&create, "create with a TOML config");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(conf.contains("DISK_GB=77"), "{conf}");
    assert!(
        env.calls_log()
            .contains(&format!("set {} --disk-size 77", env.vm)),
        "{}",
        env.calls_log()
    );

    // ssh_config_sync = false → ~/.ssh/config must not be created
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "up");
    assert!(
        !env.tmp.join("home/.ssh/config").exists(),
        "~/.ssh/config must not be created"
    );
    env.kill_runners();
}

#[test]
fn sandbox_config_sh_layer_applies() {
    let env = setup("cfgsh");
    let cfg = env.tmp.join("custom-config.sh");
    fs::write(&cfg, "DEFAULT_CPU=\"7\"\nVM_NAME_PREFIX=\"sb-\"\n").unwrap();

    // the name gets the sb- prefix, the config supplies the CPU default
    let create = env.run(
        &["create", "worker", "--image", "local-base"],
        &[("SANDBOX_CONFIG", cfg.to_str().unwrap())],
    );
    assert_success(&create, "create with SANDBOX_CONFIG");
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
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "up");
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
    let out = env.run(
        &["list"],
        &[("SANDBOX_STATE_DIR", blocker.to_str().unwrap())],
    );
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

    let list = env.run(&["mount", env.vm.as_str(), "list"], &[]);
    assert_success(&list, "mount list on a linux guest");
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(
        list_out.contains("guest mount root: /mnt/shared"),
        "{list_out}"
    );
    assert!(list_out.contains("# guest: /mnt/shared/work"), "{list_out}");
    env.kill_runners();
}
