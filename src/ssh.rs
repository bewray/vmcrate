//! SSH: options, interactive login/exec, key installation with password
//! auto-fill (no sshpass, and no hard `expect` dependency — see
//! [`run_expect_ssh_ex`] for the carrier selection).
//!
//! Two carriers implement the same contract (password auto-fill, suppressed
//! output, exit-code passthrough):
//!
//! 1. **expect carrier** — the historical path (macOS bundles `expect`).
//!    Selected whenever an `expect` binary is available, so the
//!    live-verified behavior on macOS stays bit-identical.
//! 2. **native carrier** — pure OpenSSH facilities, for hosts without
//!    `expect` (Linux, Windows): password prompts are answered through
//!    OpenSSH's own askpass facility (`SSH_ASKPASS` +
//!    `SSH_ASKPASS_REQUIRE=force`), remote `sudo` prompts over `-tt` are
//!    answered by pre-feeding the password through the forwarded stdin (the
//!    remote pty buffers it until sudo reads it), and flows without a
//!    configured password fail fast in `BatchMode` instead of prompting.

use crate::api::vm_ip;
use crate::config::Config;
use crate::state::State;
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Use a vmcrate-owned trust store and a stable per-VM alias. `accept-new`
/// pins the first host key seen for this VM and rejects later changes.
pub fn ssh_opts(state: &State, name: &str) -> Vec<String> {
    vec![
        "-F".to_string(),
        "none".to_string(),
        "-i".to_string(),
        state.ssh_key().to_string_lossy().to_string(),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-o".to_string(),
        "IdentityAgent=none".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        "ForwardX11=no".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=accept-new".to_string(),
        "-o".to_string(),
        format!("UserKnownHostsFile={}", state.ssh_known_hosts().display()),
        "-o".to_string(),
        "GlobalKnownHostsFile=none".to_string(),
        "-o".to_string(),
        format!("HostKeyAlias={name}"),
        "-o".to_string(),
        "LogLevel=ERROR".to_string(),
    ]
}

/// Encode command arguments as one POSIX-shell command for OpenSSH's remote
/// command field. OpenSSH joins multiple local command arguments with spaces,
/// so callers must send this as exactly one remote argument.
pub fn quote_remote_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| format!("'{}'", arg.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Remove a VM's pinned host key when that VM is deleted and may later be
/// recreated with a new host key.
pub fn remove_host_key(state: &State, name: &str) -> Result<()> {
    let known_hosts = state.ssh_known_hosts();
    if !known_hosts.is_file() {
        return Ok(());
    }
    let status = Command::new("ssh-keygen")
        .args(["-R", name, "-f"])
        .arg(&known_hosts)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("failed to remove the VM host key with ssh-keygen")?;
    if !status.success() {
        bail!("ssh-keygen could not remove host key for VM '{name}' ({status})");
    }
    Ok(())
}

/// Password auto-fill ssh (keyinstall / net / mount plumbing).
///
/// Name kept for the historical call sites: expect is only one of the two
/// carriers (see [`run_expect_ssh_ex`]).
pub fn run_expect_ssh(cfg: &Config, state: &State, name: &str, remote_cmd: &str) -> Result<()> {
    run_expect_ssh_ex(cfg, state, name, "", remote_cmd)
}

/// Variant with extra ssh flags before the options (e.g. `-tt` so a remote
/// sudo can prompt on the pseudo-tty). Same contract otherwise.
///
/// The carrier is chosen by capability, not per call site: an `expect`
/// binary (when present — macOS bundles it) runs the historical script, so
/// Unix behavior stays identical; hosts without `expect` get the native
/// OpenSSH askpass/stdin mechanism with the same observable contract
/// (password auto-fill, suppressed output, exit-code passthrough). Tests pin
/// the choice through `VMCRATE_EXPECT_BIN` (symmetric with `VMCRATE_TART_BIN`):
/// set it to a path to force that binary, or to the empty string to force the
/// native carrier even where `expect` exists.
pub fn run_expect_ssh_ex(
    cfg: &Config,
    state: &State,
    name: &str,
    ssh_flags: &str,
    remote_cmd: &str,
) -> Result<()> {
    match expect_carrier_bin() {
        Some(bin) => run_expect_carrier(&bin, cfg, state, name, ssh_flags, remote_cmd),
        None => run_native_ssh(cfg, state, name, ssh_flags, remote_cmd),
    }
}

/// Locate the `expect` carrier: the pinned `VMCRATE_EXPECT_BIN` wins
/// (empty = explicitly disabled, the native carrier is forced), otherwise
/// PATH is scanned.
fn expect_carrier_bin() -> Option<std::ffi::OsString> {
    match std::env::var_os("VMCRATE_EXPECT_BIN") {
        Some(pinned) if !pinned.is_empty() => Some(pinned),
        Some(_) => None,
        None => crate::fsx::which("expect").map(|p| p.into_os_string()),
    }
}

/// The historical expect carrier: the script is fed to the expect stdin;
/// log_user is off. Behavior is unchanged since the removal of the hard
/// `expect` dependency (A1.3) — this path only runs when `expect` exists.
fn run_expect_carrier(
    bin: &std::ffi::OsStr,
    cfg: &Config,
    state: &State,
    name: &str,
    ssh_flags: &str,
    remote_cmd: &str,
) -> Result<()> {
    let ip = vm_ip(cfg, name).unwrap_or_default();
    let timeout = std::env::var("VMCRATE_SSH_READY_TIMEOUT_SECONDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(180));
    wait_for_ssh(&ip, timeout)?;
    let user = state.conf_value(name, "SSH_USER", "")?;
    let pass = state.conf_value(name, "SSH_PASSWORD", "")?;
    // defense in depth: `create` validates SSH_USER already — an old or
    // hand-edited conf must not reach the expect script either
    crate::security::check_ssh_user(&user)?;
    let opts = ssh_opts(state, name)
        .iter()
        .map(|arg| format!("\"{}\"", tcl_escape(arg)))
        .collect::<Vec<_>>()
        .join(" ");
    let target = format!("\"{}\"", tcl_escape(&format!("{user}@{ip}")));
    let script = expect_script(ssh_flags, &opts, &target, remote_cmd);

    let mut child = Command::new(bin)
        // the password travels out of band: it never appears inside the
        // Tcl script, so a hostile value cannot break out into host-side
        // code (the script only references $env(VMCRATE_EXPECT_PASS))
        .env("VMCRATE_EXPECT_PASS", &pass)
        .stdin(Stdio::piped())
        .spawn()
        .context("failed to spawn expect")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .context("failed to write the script to expect")?;
    }
    let status = child.wait()?;
    if !status.success() {
        bail!("ssh via expect failed ({status})");
    }
    Ok(())
}

/// The native carrier (no `expect`, works on every host with OpenSSH):
///
/// - with a configured password: OpenSSH's own askpass facility supplies it
///   (`SSH_ASKPASS` + `SSH_ASKPASS_REQUIRE=force`); the helper is a static
///   script that prints `$VMCRATE_SSH_PASS`, so the password stays out of
///   argv and out of any script, exactly like the expect carrier's
///   environment hand-off. Under `-tt` (the net.rs sudo step) the password is
///   additionally pre-fed through the forwarded stdin: the remote pty buffers
///   the line until sudo prompts for it — the same answer expect's
///   `send ... \r` used to produce.
/// - without a password: `-o BatchMode=yes` fail-fast with the ssh stderr —
///   there is nobody to prompt interactively in these non-tty flows.
fn run_native_ssh(
    cfg: &Config,
    state: &State,
    name: &str,
    ssh_flags: &str,
    remote_cmd: &str,
) -> Result<()> {
    let ip = vm_ip(cfg, name).unwrap_or_default();
    let timeout = std::env::var("VMCRATE_SSH_READY_TIMEOUT_SECONDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(180));
    wait_for_ssh(&ip, timeout)?;
    let user = state.conf_value(name, "SSH_USER", "")?;
    let pass = state.conf_value(name, "SSH_PASSWORD", "")?;
    // defense in depth: `create` validates SSH_USER already — an old or
    // hand-edited conf must not reach the ssh target either
    crate::security::check_ssh_user(&user)?;

    let password_auth = !pass.is_empty();
    let mut cmd = Command::new("ssh");
    if password_auth {
        let helper = ensure_askpass_helper(state)?;
        cmd.env("SSH_ASKPASS", &helper);
        // force: answer prompts through askpass even when a tty exists,
        // so the flow is deterministic in scripts and CI
        cmd.env("SSH_ASKPASS_REQUIRE", "force");
        // OpenSSH < 8.4 ignores SSH_ASKPASS_REQUIRE and only falls back to
        // askpass without a tty and with DISPLAY set; harmless on >= 8.4.
        cmd.env("DISPLAY", ":0");
        // out of band: the helper reads the password from the environment,
        // it never appears in argv or in any file
        cmd.env("VMCRATE_SSH_PASS", &pass);
    } else {
        cmd.arg("-o").arg("BatchMode=yes");
    }
    for flag in ssh_flags.split_whitespace() {
        cmd.arg(flag);
    }
    cmd.args(ssh_opts(state, name));
    cmd.arg(format!("{user}@{ip}"));
    cmd.arg(remote_cmd);
    // the historical carrier suppressed all output (log_user 0); stdout is
    // discarded and stderr is captured so a failure can quote the reason.
    // With -tt this also swallows the pty echo of the pre-fed password.
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::piped());
    if password_auth && ssh_flags.split_whitespace().any(|f| f == "-tt") {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().context("failed to spawn ssh")?;
    if let Some(mut stdin) = child.stdin.take() {
        // pre-feed for -tt sudo flows: the remote pty line discipline buffers
        // the input until sudo reads its prompt. Only -tt may receive it:
        // without a pty the line would land in the remote command's stdin.
        stdin
            .write_all(format!("{pass}\n").as_bytes())
            .context("failed to feed the ssh stdin")?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let tail = stderr_tail(&out.stderr);
        if password_auth {
            if tail.is_empty() {
                bail!("ssh failed ({})", out.status);
            }
            bail!("ssh failed ({}): {tail}", out.status);
        }
        // BatchMode fail-fast: say why the run was non-interactive
        if tail.is_empty() {
            bail!(
                "ssh failed in BatchMode ({}) — no SSH_PASSWORD is configured for '{name}'",
                out.status
            );
        }
        bail!(
            "ssh failed in BatchMode ({}) — no SSH_PASSWORD is configured for '{name}': {tail}",
            out.status
        );
    }
    Ok(())
}

/// The static askpass helper: reads the password from the environment and
/// prints it for OpenSSH. Contains no secret itself, so it is written once
/// (idempotently) under the state dir.
#[cfg(unix)]
fn ensure_askpass_helper(state: &State) -> Result<std::path::PathBuf> {
    let path = state.dir.join("ssh-askpass");
    crate::fsx::write_atomic(&path, askpass_helper_script(), 0o700)
        .with_context(|| format!("failed to write the ssh askpass helper {}", path.display()))?;
    Ok(path)
}

/// Windows variant: `fsx::windows` still fails closed (A1.4 lands the real
/// seam), and a `.cmd` needs no permission bits anyway — a plain write is
/// enough for a file that contains no secret (it reads the password from the
/// environment at askpass time).
#[cfg(not(unix))]
fn ensure_askpass_helper(state: &State) -> Result<std::path::PathBuf> {
    let path = state.dir.join("ssh-askpass.cmd");
    std::fs::create_dir_all(&state.dir)
        .with_context(|| format!("failed to create {}", state.dir.display()))?;
    std::fs::write(&path, askpass_helper_script())
        .with_context(|| format!("failed to write the ssh askpass helper {}", path.display()))?;
    Ok(path)
}

/// The askpass helper body (pure — unit-tested): the password is referenced
/// through the environment only, never embedded.
#[cfg(unix)]
fn askpass_helper_script() -> &'static str {
    "#!/bin/sh\nprintf '%s\\n' \"$VMCRATE_SSH_PASS\"\n"
}

/// `.cmd` variant for the Windows askpass contract.
#[cfg(not(unix))]
fn askpass_helper_script() -> &'static str {
    "@echo off\r\nif defined VMCRATE_SSH_PASS echo %VMCRATE_SSH_PASS%\r\n"
}

/// The last few lines of ssh stderr, front-truncated to a safe size — the
/// failure detail the expect carrier used to swallow (`log_user 0`).
fn stderr_tail(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let mut lines: Vec<&str> = text.lines().collect();
    if lines.len() > 6 {
        lines = lines.split_off(lines.len() - 6);
    }
    let mut tail = lines.join("\n");
    let chars = tail.chars().count();
    if chars > 600 {
        tail = tail.chars().skip(chars - 600).collect();
    }
    tail.trim().to_string()
}

/// A VM can receive its DHCP lease before sshd is ready (notably on the first
/// Ubuntu boot). Wait for the TCP listener before starting either carrier
/// (expect or native ssh), which would otherwise fail immediately with exit
/// status 255 on a connection refusal.
fn wait_for_ssh(ip: &str, timeout: Duration) -> Result<()> {
    let addr: SocketAddr = format!("{ip}:22")
        .parse()
        .with_context(|| format!("invalid SSH address '{ip}'"))?;
    wait_for_ssh_addr(addr, timeout)
}

fn wait_for_ssh_addr(addr: SocketAddr, timeout: Duration) -> Result<()> {
    if timeout.is_zero() {
        return Ok(());
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("SSH readiness timeout is out of range")?;
    loop {
        if TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "SSH on {addr} did not become ready within {}s",
                timeout.as_secs()
            );
        }
        thread::sleep(Duration::from_millis(500));
    }
}

/// Tcl escape for a value embedded in the expect script's double-quoted
/// strings: `$` and `[` would trigger substitution, `"` would end the string.
/// The password never goes through this path at all — it arrives via the
/// process environment (see run_expect_ssh_ex).
fn tcl_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, '\\' | '"' | '[' | '$') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod trust_tests {
    use super::*;

    #[test]
    fn ssh_options_pin_each_vm_in_the_vmcrate_store() {
        let state = State::new(std::env::temp_dir().join("vmcrate-ssh-test"));
        let opts = ssh_opts(&state, "sandbox-worker");
        assert!(opts.contains(&"StrictHostKeyChecking=accept-new".to_string()));
        assert!(opts.contains(&format!(
            "UserKnownHostsFile={}",
            state.ssh_known_hosts().display()
        )));
        assert!(opts.contains(&"HostKeyAlias=sandbox-worker".to_string()));
        assert!(!opts.iter().any(|arg| arg.contains("/dev/null")));
        assert_eq!(&opts[..2], &["-F", "none"]);
        assert!(opts.contains(&"IdentityAgent=none".to_string()));
        assert!(opts.contains(&"ForwardAgent=no".to_string()));
        assert!(opts.contains(&"ForwardX11=no".to_string()));
    }
}

#[cfg(test)]
mod remote_argv_tests {
    use super::quote_remote_argv;
    use std::process::Command;

    fn posix_shell_for_test() -> std::path::PathBuf {
        #[cfg(windows)]
        {
            // The guest command syntax remains POSIX on a Windows host.
            // CI includes Git for Windows; use its real shell rather than
            // cmd.exe, a WSL launcher, or a test-only parser.
            let exec = Command::new("git.exe")
                .arg("--exec-path")
                .env_remove("GIT_EXEC_PATH")
                .output()
                .expect("locate the Git for Windows POSIX shell");
            assert!(exec.status.success(), "git --exec-path failed");
            let exec_path = std::path::Path::new(
                std::str::from_utf8(&exec.stdout)
                    .expect("Git returned a non-UTF-8 exec path")
                    .trim(),
            );
            assert!(exec_path.is_absolute(), "Git returned a relative exec path");
            exec_path
                .ancestors()
                .map(|dir| dir.join("usr").join("bin").join("sh.exe"))
                .take(5)
                .find(|candidate| candidate.is_file())
                .expect("Git for Windows did not provide usr/bin/sh.exe")
        }
        #[cfg(not(windows))]
        {
            std::path::PathBuf::from("/bin/sh")
        }
    }

    #[test]
    fn posix_shell_round_trips_arbitrary_arguments() {
        let argv = [
            "printf".to_string(),
            "%s\\000".to_string(),
            "space arg".to_string(),
            "single'quote".to_string(),
            "double\"quote".to_string(),
            "$HOME".to_string(),
            "back\\slash".to_string(),
            "line\nbreak".to_string(),
            "Привет".to_string(),
            String::new(),
            "-leading-option".to_string(),
        ];
        let remote = quote_remote_argv(&argv);
        let mut expected = Vec::new();
        for arg in &argv[2..] {
            expected.extend_from_slice(arg.as_bytes());
            expected.push(0);
        }
        let output = Command::new(posix_shell_for_test())
            .arg("-c")
            .arg(remote)
            .output()
            .expect("run POSIX shell");
        assert!(output.status.success());
        assert_eq!(output.stdout, expected);
    }
}

/// The expect script for one login (pure — covered by tests). The password is
/// deliberately absent from the arguments: it is referenced as
/// `$env(VMCRATE_EXPECT_PASS)` and delivered through the process environment.
fn expect_script(ssh_flags: &str, opts: &str, target: &str, remote_cmd: &str) -> String {
    let remote = tcl_escape(remote_cmd);
    format!(
        "set timeout 60\n\
         log_user 0\n\
         spawn ssh {ssh_flags} {opts} {target} \"{remote}\"\n\
         expect {{\n\
         \x20 -re \"(?i)(password|passphrase)\" {{ send \"$env(VMCRATE_EXPECT_PASS)\\r\"; exp_continue }}\n\
         \x20 eof\n\
         }}\n\
         catch wait result\n\
         exit [lindex $result 3]\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcl_escape_neutralizes_substitution_and_quoting() {
        assert_eq!(tcl_escape("plain"), "plain");
        assert_eq!(tcl_escape("a\"b"), "a\\\"b");
        assert_eq!(tcl_escape("a$b"), "a\\$b");
        assert_eq!(tcl_escape("a[b]"), "a\\[b]");
        assert_eq!(tcl_escape("a\\b"), "a\\\\b");
    }

    #[test]
    fn expect_script_keeps_the_password_out_of_band() {
        let script = expect_script(
            "-tt",
            "-i /key -o IdentitiesOnly=yes",
            "admin@192.168.64.2",
            "echo 'ssh-ed25519 AAA' >> ~/.ssh/authorized_keys",
        );
        // the password is never embedded — only the environment reference
        assert!(script.contains("$env(VMCRATE_EXPECT_PASS)"), "{script}");
        assert!(!script.contains("send \"p"), "{script}");
        // single quotes survive unescaped (Tcl needs none inside double quotes)
        assert!(script.contains("echo 'ssh-ed25519 AAA'"), "{script}");
        assert!(script.starts_with("set timeout 60"), "{script}");
    }

    #[cfg(unix)]
    #[test]
    fn askpass_helper_prints_the_environment_password_only() {
        let script = askpass_helper_script();
        assert!(script.starts_with("#!/bin/sh"), "{script}");
        // the helper carries no secret: it only references the environment
        assert!(script.contains("$VMCRATE_SSH_PASS"), "{script}");
        assert!(!script.contains("admin"), "{script}");
        // printf with a literal format is inert to % and backslashes in the value
        assert!(script.contains("printf '%s\\n'"), "{script}");
    }

    #[test]
    fn stderr_tail_keeps_the_last_lines_and_stays_bounded() {
        assert_eq!(stderr_tail(b""), "");
        assert_eq!(stderr_tail(b"line1\nline2\n"), "line1\nline2");
        let long = (0..50)
            .map(|i| format!("error line {i}"))
            .collect::<Vec<_>>();
        let tail = stderr_tail(long.join("\n").as_bytes());
        assert!(tail.starts_with("error line 44"), "{tail}");
        assert!(tail.ends_with("error line 49"), "{tail}");
        // a single very long line is front-truncated on a char boundary
        let wide = "П".repeat(2000);
        let tail = stderr_tail(wide.as_bytes());
        assert_eq!(tail.chars().count(), 600);
        assert!(!tail.starts_with(char::is_whitespace), "{tail}");
    }

    #[test]
    fn ssh_readiness_wait_rejects_invalid_addresses() {
        let err = wait_for_ssh("not-an-ip", Duration::from_millis(1)).unwrap_err();
        assert!(err.to_string().contains("invalid SSH address"));
    }

    #[test]
    fn ssh_readiness_rejects_unrepresentable_timeout() {
        let addr: SocketAddr = "127.0.0.1:22".parse().unwrap();
        let err = wait_for_ssh_addr(addr, Duration::from_secs(u64::MAX)).unwrap_err();
        assert!(err.to_string().contains("timeout is out of range"));
    }

    #[test]
    fn ssh_readiness_waits_for_a_delayed_listener() {
        use std::net::TcpListener;
        use std::time::SystemTime;

        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let server = thread::spawn(move || {
            thread::sleep(Duration::from_millis(250));
            let listener = TcpListener::bind(addr).unwrap();
            let _ = listener.accept();
        });
        let started = SystemTime::now();
        wait_for_ssh_addr(addr, Duration::from_secs(3)).unwrap();
        assert!(started.elapsed().unwrap() >= Duration::from_millis(200));
        // Connect once so the test server's accept can finish.
        let _ = TcpStream::connect(addr);
        server.join().unwrap();
    }
}
