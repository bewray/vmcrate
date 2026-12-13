//! Shared integration-test harness: the fake `tart`/`rsync`/`ssh`/`expect`/`scp`
//! shims plus the isolated per-test environment. Both test binaries
//! (`cli`, `security`) include this module; items unused by one binary are
//! allowed to sit idle, hence the dead_code allowance.

#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

pub static COUNTER: AtomicU32 = AtomicU32::new(0);

pub struct Env {
    pub tmp: PathBuf,
    pub shim: PathBuf,
    /// The fake vetu binary (BACKEND=vetu tests point VMCRATE_VETU_BIN here).
    pub vetu_shim: PathBuf,
    /// The fake vmicro binary (BACKEND=micro tests point VMCRATE_MICRO_BIN
    /// here).
    pub micro_shim: PathBuf,
    /// The fake powershell.exe (BACKEND=hyperv tests point
    /// VMCRATE_HYPERV_POWERSHELL here).
    pub powershell_shim: PathBuf,
    /// A unique VM name per test — parallel tests must not see each other's
    /// processes in ps (vm_run_mode matches by name).
    pub vm: String,
}

/// The fake curl: logs argv (never receives secrets on it — vmcrate sends the
/// OAuth body via stdin, which lands in curl.body), honors FAKE_CURL_EXIT and
/// answers with FAKE_CURL_BODY.
const CURL: &str = r#"#!/bin/bash
FAKE="${VMCRATE_FAKE_DIR:?}"
printf 'curl %s\n' "$*" >> "$FAKE/curl.log"
cat > "$FAKE/curl.body" 2>/dev/null
[ -n "${FAKE_CURL_EXIT:-}" ] && { echo "fake curl failure" >&2; exit "$FAKE_CURL_EXIT"; }
body='{"access_token":"TEST_ACCESS","refresh_token":"TEST_REFRESH","expires_in":3600,"scope":"repo"}'
[ -n "${FAKE_CURL_BODY:-}" ] && body="$FAKE_CURL_BODY"
printf '%s' "$body"
exit 0
"#;

/// The fake `open`: the OAuth login "browser" — logs the URL, opens nothing.
const OPEN: &str =
    "#!/bin/bash\nprintf 'open %s\\n' \"$*\" >> \"${VMCRATE_FAKE_DIR:?}/open.log\"\nexit 0\n";

/// The fake tart: logs every call into calls.log and keeps the VM state in files.
const SHIM: &str = r#"#!/bin/bash
# Fake tart for the vmcrate integration tests.
FAKE="${VMCRATE_FAKE_DIR:?}"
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
  pull) echo "$1" >> "$names"; exit 0 ;;
  clone) echo "$2" >> "$names"; echo stopped > "$FAKE/state.$2"; exit 0 ;;
  set)
    case "$*" in
      *--disk-size*) [ "${FAKE_DISK_FAIL:-0}" = "1" ] && exit 1 ;;
    esac
    exit 0 ;;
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
    # kill only this VM's runner: the cmdline ends with the VM name, so a
    # trailing ERE anchor keeps sibling VMs alive (docker stop semantics)
    pkill -f "tart run/runner.* $1$" 2>/dev/null
    exit 0 ;;
  delete)
    [ "${FAKE_DELETE_FAIL:-0}" = "1" ] && exit 1
    if [ -f "$names" ]; then
      grep -v "^$1$" "$names" > "$names.tmp" 2>/dev/null
      mv "$names.tmp" "$names"
    fi
    rm -f "$FAKE/state.$1"
    exit 0 ;;
  *) echo "fake tart: unknown command: $cmd" >&2; exit 1 ;;
esac
"#;

/// The fake vetu: identical protocol to the tart shim; the list shape is
/// `Source Name Disk State` (4 columns, from the vetu source); `run` is
/// always headless (no graphics flag exists).
const VETU_SHIM: &str = r#"#!/bin/bash
# Fake vetu for the vmcrate integration tests.
FAKE="${VMCRATE_FAKE_DIR:?}"
LOG="$FAKE/calls.log"
printf '%s\n' "$*" >> "$LOG"
cmd="$1"; shift 2>/dev/null
names="$FAKE/names"
state_of() { if [ -f "$FAKE/state.$1" ]; then cat "$FAKE/state.$1"; else echo stopped; fi; }
case "$cmd" in
  --version|-v) echo "vetu 0.3-fake"; exit 0 ;;
  list)
    if [ "${1:-}" = "--quiet" ]; then [ -f "$names" ] && cat "$names"; exit 0; fi
    echo "Source Name Disk State"
    [ -f "$names" ] || exit 0
    while IFS= read -r n; do
      [ -n "$n" ] || continue
      printf 'local  %s  60GB  %s\n' "$n" "$(state_of "$n")"
    done < "$names"
    exit 0 ;;
  ip)
    s=$(state_of "$1"); [ "$s" = "running" ] && echo "192.168.64.2"
    exit 0 ;;
  pull) echo "$1" >> "$names"; exit 0 ;;
  clone) echo "$2" >> "$names"; echo stopped > "$FAKE/state.$2"; exit 0 ;;
  set)
    case "$*" in
      *--disk-size*) [ "${FAKE_DISK_FAIL:-0}" = "1" ] && exit 1 ;;
    esac
    exit 0 ;;
  run)
    last=""; for a in "$@"; do last="$a"; done
    n="$last"
    echo running > "$FAKE/state.$n"
    nohup "$FAKE/vetu run/runner" "headless" 20 "$n" >/dev/null 2>&1 &
    exit 0 ;;
  stop)
    echo stopped > "$FAKE/state.$1"
    pkill -f "vetu run/runner.* $1$" 2>/dev/null
    exit 0 ;;
  delete)
    [ "${FAKE_DELETE_FAIL:-0}" = "1" ] && exit 1
    if [ -f "$names" ]; then
      grep -v "^$1$" "$names" > "$names.tmp" 2>/dev/null
      mv "$names.tmp" "$names"
    fi
    rm -f "$FAKE/state.$1"
    exit 0 ;;
  *) echo "fake vetu: unknown command: $cmd" >&2; exit 1 ;;
esac
"#;

/// The "live tart run process": the cmdline must contain "tart run" and end
/// with the VM name — vm_run_mode finds the mode via ps, like the bash version.
const RUNNER: &str =
    "#!/bin/bash\n# args: <mode-flag> <seconds> <name>; keeps the process alive\nsleep \"$2\"\n";

/// The fake `vmicro`: the micro backend's shim (M1.3), modeling the
/// vmcrate↔vmicro contract (docs/micro/contract.md). Logs argv into
/// `$FAKE/vmicro-calls.log`, keeps per-VM state files (`$FAKE/state.<name>`
/// = running; a missing file answers the contract's 129 unknown-instance
/// exit), dumps the spawn stdin spec into `$FAKE/spawn-spec.json`, and
/// honors the FAKE_MICRO_EXIT (generic), FAKE_MICRO_SPAWN_EXIT,
/// FAKE_MICRO_STATUS_EXIT and FAKE_MICRO_STOP_EXIT failure modes. `--version`
/// answers the pinned `vmicro <semver> sha256-<hex>` shape.
const MICRO_SHIM: &str = r#"#!/bin/bash
# Fake vmicro for the vmcrate integration tests.
FAKE="${VMCRATE_FAKE_DIR:?}"
LOG="$FAKE/vmicro-calls.log"
printf '%s\n' "$*" >> "$LOG"
printf '%s\n' "${VMICRO_STATE_DIR:-}" >> "$FAKE/vmicro-state-dirs.log"
cmd="$1"; shift
name=""; prev=""
for a in "$@"; do
  if [ "$prev" = "--name" ]; then name="$a"; fi
  prev="$a"
done
[ -n "${FAKE_MICRO_EXIT:-}" ] && { echo "fake vmicro failure" >&2; exit "$FAKE_MICRO_EXIT"; }
case "$cmd" in
  --version|-V) echo "vmicro 0.1.0-fake sha256-fake0123"; exit 0 ;;
  spawn)
    cat > "$FAKE/spawn-spec.json"
    name="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("name", ""))' "$FAKE/spawn-spec.json")"
    [ -n "${FAKE_MICRO_SPAWN_EXIT:-}" ] && { echo "fake vmicro spawn failure" >&2; exit "$FAKE_MICRO_SPAWN_EXIT"; }
    echo running > "$FAKE/state.$name"
    exit 0 ;;
  status)
    [ -n "${FAKE_MICRO_STATUS_EXIT:-}" ] && { echo "fake vmicro status failure" >&2; exit "$FAKE_MICRO_STATUS_EXIT"; }
    if [ -f "$FAKE/state.$name" ]; then
      state=$(cat "$FAKE/state.$name")
      printf '{"image":null,"name":"%s","pid":4242,"state":"%s"}\n' "$name" "$state"
      exit 0
    fi
    echo "fake vmicro: unknown instance: $name" >&2
    exit 129 ;;
  stop)
    [ -n "${FAKE_MICRO_STOP_EXIT:-}" ] && { echo "fake vmicro stop failure" >&2; exit "$FAKE_MICRO_STOP_EXIT"; }
    rm -f "$FAKE/state.$name"
    exit 0 ;;
  exec)
    printf '%s\n' "$*" >> "$FAKE/vmicro-exec.log"
    printf '%s\n' "exec:$*" >> "$FAKE/vmicro-markers.log"
    printf '%s\n' "exec $*" >> "$FAKE/vmicro-calls.log"
    printf '%s\n' "${VMICRO_STATE_DIR:-}" >> "$FAKE/vmicro-state-dirs.log"
    exit "${FAKE_MICRO_EXEC_EXIT:-0}" ;;
  copy-in)
    printf '%s\n' "$*" >> "$FAKE/vmicro-copy-in.log"
    printf '%s\n' "copy-in $*" >> "$FAKE/vmicro-calls.log"
    printf '%s\n' "${VMICRO_STATE_DIR:-}" >> "$FAKE/vmicro-state-dirs.log"
    exit_var=unset; [ "${FAKE_MICRO_COPY_EXIT+x}" = x ] && exit_var=set
    stderr_var=unset; [ "${FAKE_MICRO_COPY_STDERR+x}" = x ] && stderr_var=set
    src=""; prev=""
    for a in "$@"; do
      if [ "$prev" = "--src" ]; then src="$a"; break; fi
      prev="$a"
    done
    printf 'exit-var=%s stderr-var=%s src=%s\n' "$exit_var" "$stderr_var" "$src" >> "$FAKE/vmicro-copy-in.log"
    if [ -f "${FAKE_COPY_IN_SRC:-}" ]; then echo "--src must be a directory" >&2; exit 126; fi
    [ -n "${FAKE_MICRO_COPY_EXIT:-}" ] && { printf '%s' "${FAKE_MICRO_COPY_STDERR:-fake vmicro copy-in failure}" >&2; exit "$FAKE_MICRO_COPY_EXIT"; }
    exit "${FAKE_MICRO_COPY_EXIT:-0}" ;;
esac
echo "fake vmicro: unknown verb: $cmd" >&2
exit 2
"#;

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

pub fn setup(tag: &str) -> Env {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    // IMPORTANT: never std::env::temp_dir() — on macOS it is /var/folders →
    // /private/var → a system zone that the mount policy forbids.
    let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let tmp = PathBuf::from(base)
        .join("Dev")
        .join(format!(".vmcrate-test-{}-{tag}-{n}", std::process::id()));
    fs::create_dir_all(tmp.join("home")).unwrap();
    fs::create_dir_all(tmp.join("state")).unwrap();
    let fake = tmp.join("fake");
    fs::create_dir_all(fake.join("tart run")).unwrap();
    let fakebin = tmp.join("fakebin");
    fs::create_dir_all(&fakebin).unwrap();
    // ssh always behaves as "key not installed" — deterministic, no real network;
    // every invocation is logged so tests can assert the exact ssh arguments
    // fake ssh: logs every invocation; `cat /etc/hosts` serves the last
    // uploaded hosts file so the net-sync round trip is modelled
    let ssh = fakebin.join("ssh");
    fs::write(
        &ssh,
        "#!/bin/bash\nprintf 'ssh %s\\n' \"$*\" >> \"${VMCRATE_FAKE_DIR:?}/ssh.log\"\ncat >/dev/null 2>/dev/null || true\ncase \"$*\" in\n  *\"cat /etc/hosts\"*) [ -f \"${VMCRATE_FAKE_DIR:?}/hosts\" ] && cat \"${VMCRATE_FAKE_DIR:?}/hosts\"; exit \"${FAKE_SSH_EXIT:-1}\" ;;\nesac\nexit \"${FAKE_SSH_EXIT:-1}\"\n",
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    // fake expect: saves the script from stdin and the delivered password
    // (out of band, via the process environment) so tests can assert that a
    // hostile password never lands inside the Tcl script; the exit code is
    // configurable
    let expect = fakebin.join("expect");
    fs::write(
        &expect,
        "#!/bin/bash\ncat > \"${VMCRATE_FAKE_DIR:?}/expect.script\"\nprintf '%s' \"${VMCRATE_EXPECT_PASS-}\" > \"${VMCRATE_FAKE_DIR:?}/expect.pass\"\nexit \"${FAKE_EXPECT_EXIT:-0}\"\n",
    )
    .unwrap();
    fs::set_permissions(&expect, fs::Permissions::from_mode(0o755)).unwrap();
    // fake scp: logs the arguments (never the values) and succeeds by default;
    // a hosts upload lands in $FAKE/hosts so `cat /etc/hosts` can read it back.
    // -F/-i/-o/-P take a value — skip it, so config and key paths are not
    // mistaken for the source file.
    let scp = fakebin.join("scp");
    fs::write(
        &scp,
        "#!/bin/bash\nprintf 'scp %s\\n' \"$*\" >> \"${VMCRATE_FAKE_DIR:?}/scp.log\"\nsrc=\"\"; dst=\"\"; prev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"needval\" ]; then prev=\"\"; continue; fi\n  case \"$a\" in\n    -F|-i|-o|-P) prev=\"needval\" ;;\n    -*) ;;\n    *) if [ -z \"$src\" ]; then src=\"$a\"; else dst=\"$a\"; fi ;;\n  esac\ndone\ncase \"$dst\" in\n  *vmcrate-hosts-*) cp \"$src\" \"${VMCRATE_FAKE_DIR:?}/hosts\" 2>/dev/null ;;\nesac\nexit \"${FAKE_SCP_EXIT:-0}\"\n",
    )
    .unwrap();
    fs::set_permissions(&scp, fs::Permissions::from_mode(0o755)).unwrap();
    let rsync = fakebin.join("rsync");
    fs::write(&rsync, RSYNC).unwrap();
    fs::set_permissions(&rsync, fs::Permissions::from_mode(0o755)).unwrap();
    let curl = fakebin.join("curl");
    fs::write(&curl, CURL).unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();
    let open = fakebin.join("open");
    fs::write(&open, OPEN).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    let shim = fake.join("tart");
    fs::write(&shim, SHIM).unwrap();
    fs::write(fake.join("tart run/runner"), RUNNER).unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(
        fake.join("tart run/runner"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    // The fake vetu: the same call-logging protocol, tart-like shape (vetu
    // mirrors the tart CLI); `run` knows no graphics flag — headless only.
    fs::create_dir_all(fake.join("vetu run")).unwrap();
    let vetu_shim = fake.join("vetu");
    fs::write(&vetu_shim, VETU_SHIM).unwrap();
    fs::write(fake.join("vetu run/runner"), RUNNER).unwrap();
    fs::set_permissions(&vetu_shim, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(
        fake.join("vetu run/runner"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    // The fake vmicro: the micro adapter's contract shim (M1.3) — the same
    // call-logging protocol, vmicro verb shape (spawn/status/stop with
    // `--name <vm>`, JSON spawn spec on stdin).
    let micro_shim = fake.join("vmicro");
    fs::write(&micro_shim, MICRO_SHIM).unwrap();
    fs::set_permissions(&micro_shim, fs::Permissions::from_mode(0o755)).unwrap();
    // The fake powershell.exe: the Hyper-V adapter's shim-test seam (its
    // per-test fake dir sits beside it, mirroring the lib-level shim).
    fs::create_dir_all(fakebin.join("fake")).unwrap();
    let powershell_shim = fakebin.join("powershell.exe");
    fs::write(&powershell_shim, POWERSHELL_SHIM).unwrap();
    fs::set_permissions(&powershell_shim, fs::Permissions::from_mode(0o755)).unwrap();
    let vm = format!("sandbox-dev{n}");
    Env {
        tmp,
        shim,
        vetu_shim,
        micro_shim,
        powershell_shim,
        vm,
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.kill_runners();
        let _ = fs::remove_dir_all(&self.tmp);
    }
}

impl Env {
    pub fn state_dir(&self) -> PathBuf {
        self.tmp.join("state")
    }

    /// Run vmcrate with an environment isolated to this test.
    pub fn run(&self, args: &[&str], extra: &[(&str, &str)]) -> Output {
        self.run_with(args, extra, None)
    }

    /// The shared command assembly for `run*` and `spawn` — one isolated
    /// environment for every invocation.
    fn base_cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vmcrate"));
        cmd.args(args)
            .env("HOME", self.tmp.join("home"))
            .env("VMCRATE_STATE_DIR", self.state_dir())
            // The primary fake CLI models Tart on every host; Vetu tests opt
            // in explicitly below, independent of the host-aware defaults.
            .env("VMCRATE_BACKEND", "tart")
            .env("VMCRATE_LOCALE", "en")
            .env("VMCRATE_TART_BIN", &self.shim)
            .env("VMCRATE_FAKE_DIR", self.tmp.join("fake"))
            .env("VMCRATE_ALLOWED_MOUNT_ROOTS", &self.tmp)
            .env("VMCRATE_IP_WAIT_SECONDS", "10")
            .env("VMCRATE_SSH_READY_TIMEOUT_SECONDS", "0")
            // fakebin first: it overrides ssh, curl and open (and nothing else)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.tmp.join("fakebin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            );
        cmd
    }

    /// Spawn vmcrate with the same isolated environment — for interactive
    /// flows (the OAuth loopback login) the test then drives by hand.
    pub fn spawn(&self, args: &[&str], extra: &[(&str, &str)]) -> std::process::Child {
        let mut cmd = self.base_cmd(args);
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("vmcrate spawn")
    }

    /// The fake curl argv log — tokens must never appear here (the body
    /// travels via stdin, dumped into fake/curl.body instead).
    pub fn curl_log(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/curl.log")).unwrap_or_default()
    }

    /// The fake curl stdin dump — the OAuth token-exchange body.
    pub fn curl_body(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/curl.body")).unwrap_or_default()
    }

    /// The fake `open` log (the OAuth login browser).
    pub fn open_log(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/open.log")).unwrap_or_default()
    }

    pub fn run_with(&self, args: &[&str], extra: &[(&str, &str)], stdin: Option<Stdio>) -> Output {
        self.run_with_stdin(args, extra, stdin, None)
    }

    /// Variant with text on stdin (the destroy confirmation).
    pub fn run_stdin_text(&self, args: &[&str], input: &str) -> Output {
        self.run_with_stdin(args, &[], None, Some(input.to_string()))
    }

    pub fn run_with_stdin(
        &self,
        args: &[&str],
        extra: &[(&str, &str)],
        stdin: Option<Stdio>,
        text: Option<String>,
    ) -> Output {
        let mut cmd = self.base_cmd(args);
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
        cmd.output().expect("vmcrate invocation")
    }

    pub fn calls_log(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/calls.log")).unwrap_or_default()
    }

    /// The fake vmicro argv log — the micro backend analogue of `calls_log`.
    pub fn micro_calls_log(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/vmicro-calls.log")).unwrap_or_default()
    }

    /// The JSON spawn spec the fake vmicro received on stdin (the contract:
    /// the spec never travels on argv).
    pub fn micro_spawn_spec(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/spawn-spec.json")).unwrap_or_default()
    }

    /// The fake powershell argv log — every invocation of the shim, one blob
    /// per call (the hyperv analogue of `calls_log`). Must stay EMPTY on
    /// non-Windows hosts, where the Hyper-V adapter is the fail-closed stub.
    pub fn hyperv_calls_log(&self) -> String {
        fs::read_to_string(self.tmp.join("fakebin/fake/powershell-calls.log")).unwrap_or_default()
    }

    /// The fake scp log — scp calls are recorded separately from tart calls.
    pub fn scp_log(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/scp.log")).unwrap_or_default()
    }

    pub fn run_lines(&self) -> Vec<String> {
        self.calls_log()
            .lines()
            .filter(|l| l.starts_with("run "))
            .map(str::to_string)
            .collect()
    }

    /// Kill the "running" fake VMs of this test.
    pub fn kill_runners(&self) {
        let _ = Command::new("pkill")
            .arg("-f")
            .arg(format!(
                "{}/tart run/runner",
                self.tmp.join("fake").display()
            ))
            .output();
    }

    pub fn project(&self, tag: &str, files: &[(&str, &str)]) -> PathBuf {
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

    pub fn mounts_file(&self, vm: &str) -> PathBuf {
        self.state_dir().join(format!("{vm}.mounts"))
    }
}

/// The fake `powershell.exe` for the Hyper-V backend integration tests. On
/// non-Windows CI hosts the adapter is the fail-closed Windows-only stub, so
/// this shim must never actually run — tests point
/// VMCRATE_HYPERV_POWERSHELL at it and assert the calls log stays EMPTY
/// (the stub must not spawn PowerShell). If a future Windows host path ever
/// drives the CLI-level tests, the shim is ready: it logs argv (one blob per
/// invocation) and models the Hyper-V cmdlet surface with per-VM state
/// files plus FAKE_HYPERV_EXIT / FAKE_HYPERV_PROBE failure modes, exactly
/// like the lib-level shim in `src/backends/hyperv.rs`. The A2.3 mount push
/// scripts (`Enable-VMIntegrationService` + `Copy-VMFile`) are modeled too:
/// FAKE_HYPERV_GUESTSERVICE=absent exits 53 (the copy service cannot be
/// enabled), FAKE_HYPERV_COPY=error exits 51 (the guest never accepts the
/// copy) — the same failure-honesty modes as the lib-level shim.
const POWERSHELL_SHIM: &str = r#"#!/bin/bash
FAKE="$(cd "$(dirname "$0")" && pwd)/fake"
LOG="$FAKE/powershell-calls.log"
printf '%s\n' "$*" >> "$LOG"
script="$4"
q="'"
name=$(printf '%s' "$script" | sed -n "s/.*-Name ${q}\\([^${q}]*\\)${q}.*/\\1/p" | head -n1)
[ -n "${FAKE_HYPERV_EXIT:-}" ] && { echo "fake powershell failure" >&2; exit "$FAKE_HYPERV_EXIT"; }
case "$script" in
  *Get-WindowsOptionalFeature*)
    case "${FAKE_HYPERV_PROBE:-ok}" in
      off) exit 21 ;;
      nocmdlet) exit 22 ;;
    esac
    echo ok; exit 0 ;;
  *PSVersionTable*) echo "PowerShell 5.1-fake"; exit 0 ;;
esac
state_of() { if [ -f "$FAKE/state.$1" ]; then cat "$FAKE/state.$1"; else echo NotFound; fi; }
case "$script" in
  *"Get-VM -Name"*)
    s=$(state_of "$name")
    if [ "$s" = "NotFound" ]; then echo NotFound; else echo "$s"; fi
    exit 0 ;;
  *"New-VHD -ParentPath"*) echo diff > "$FAKE/clone-branch"; echo Off > "$FAKE/state.$name"; exit 0 ;;
  *Resize-VHD*) [ "${FAKE_HYPERV_RESIZE:-ok}" = "missing" ] && exit 44; exit 0 ;;
  *"Get-VMNetworkAdapter"*)
    s=$(state_of "$name")
    if [ "$s" = "Running" ] && [ -f "$FAKE/ip.$name" ]; then cat "$FAKE/ip.$name"; fi
    exit 0 ;;
  *"Enable-VMIntegrationService"*)
    # the A2.3 mount push script: the copy channel must open, then every
    # Copy-VMFile must land — failure modes model a guest that refuses both
    [ "${FAKE_HYPERV_GUESTSERVICE:-ok}" = "absent" ] && { echo "fake: Enable-VMIntegrationService failed" >&2; exit 53; }
    [ "${FAKE_HYPERV_COPY:-ok}" = "error" ] && { echo "fake: Copy-VMFile failed" >&2; exit 51; }
    exit 0 ;;
  *"Start-VM -Name"*) echo Running > "$FAKE/state.$name"; exit 0 ;;
  *"Stop-VM -Name"*) echo Off > "$FAKE/state.$name"; exit 0 ;;
  *"Remove-VM -Name"*) rm -f "$FAKE/state.$name"; exit 0 ;;
esac
exit 0
"#;

pub fn out_str(o: &Output) -> String {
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

pub fn assert_success(o: &Output, ctx: &str) {
    assert!(o.status.success(), "{ctx} must succeed:\n{}", out_str(o));
}

pub fn assert_fail(o: &Output, ctx: &str) {
    assert!(!o.status.success(), "{ctx} must fail:\n{}", out_str(o));
}
