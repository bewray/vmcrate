//! SSH: options, interactive login/exec, key installation via the system
//! expect (no sshpass).

use crate::api::vm_ip;
use crate::config::Config;
use crate::state::State;
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::process::{Command, Stdio};

/// ssh_opts() analogue: -i KEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=no
/// -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
pub fn ssh_opts(state: &State) -> Vec<String> {
    vec![
        "-i".to_string(),
        state.ssh_key().to_string_lossy().to_string(),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=no".to_string(),
        "-o".to_string(),
        "UserKnownHostsFile=/dev/null".to_string(),
        "-o".to_string(),
        "LogLevel=ERROR".to_string(),
    ]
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
    let user = state.conf_value(name, "SSH_USER", "")?;
    let pass = state.conf_value(name, "SSH_PASSWORD", "")?;
    // defense in depth: `create` validates SSH_USER already — an old or
    // hand-edited conf must not reach the expect script either
    crate::security::check_ssh_user(&user)?;
    let opts = ssh_opts(state).join(" ");
    let script = expect_script(ssh_flags, &opts, &format!("{user}@{ip}"), remote_cmd);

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
}
