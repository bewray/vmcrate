//! SSH: options, interactive login/exec, key installation via the system
//! expect (no sshpass).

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

/// run_expect_ssh() analogue: ssh with password auto-fill via expect.
/// The script is fed to the expect stdin; log_user is off.
pub fn run_expect_ssh(cfg: &Config, state: &State, name: &str, remote_cmd: &str) -> Result<()> {
    run_expect_ssh_ex(cfg, state, name, "", remote_cmd)
}

/// Variant with extra ssh flags before the options (e.g. `-tt` so a remote
/// sudo can prompt on the pseudo-tty). Same expect script otherwise.
pub fn run_expect_ssh_ex(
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

    let mut child = Command::new("expect")
        // the password travels out of band: it never appears inside the
        // Tcl script, so a hostile value cannot break out into host-side
        // code (the script only references $env(VMCRATE_EXPECT_PASS))
        .env("VMCRATE_EXPECT_PASS", &pass)
        .stdin(Stdio::piped())
        .spawn()
        .context("failed to spawn expect (bundled with macOS)")?;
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

/// A VM can receive its DHCP lease before sshd is ready (notably on the first
/// Ubuntu boot). Wait for the TCP listener before starting expect, which would
/// otherwise fail immediately with exit status 255 on a connection refusal.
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
        let output = Command::new("/bin/sh")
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
        let server = std::thread::spawn(move || {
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
