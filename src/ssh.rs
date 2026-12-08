//! SSH: options, interactive login/exec, key installation via the system expect
//! (same as the bash version — no sshpass).

use crate::config::Config;
use crate::state::State;
use crate::tart::get_ip;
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
/// The script is fed to the expect stdin — like the bash heredoc; log_user is off.
pub fn run_expect_ssh(cfg: &Config, state: &State, name: &str, remote_cmd: &str) -> Result<()> {
    let ip = get_ip(cfg, name).unwrap_or_default();
    let user = state.get_conf(name, "SSH_USER", "")?;
    let pass = state.get_conf(name, "SSH_PASSWORD", "")?;
    let opts = ssh_opts(state).join(" ");
    let script = format!(
        "set timeout 60\n\
         log_user 0\n\
         spawn ssh {opts} {user}@{ip} \"{remote_cmd}\"\n\
         expect {{\n\
         \x20 -re \"(?i)(password|passphrase)\" {{ send \"{pass}\\r\"; exp_continue }}\n\
         \x20 eof\n\
         }}\n\
         catch wait result\n\
         exit [lindex $result 3]\n"
    );

    let mut child = Command::new("expect")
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
