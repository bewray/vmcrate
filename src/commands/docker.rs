//! Explicitly forward the host Docker Engine Unix socket into a Linux guest.
//!
//! Docker daemon access is host privilege. The feature is disabled unless the
//! VM's DOCKER_ACCESS metadata is explicitly enabled by `docker enable`.

use crate::ctx::Ctx;
use anyhow::{Context, Result, bail};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

const GUEST_SOCKET: &str = "/tmp/vmcrate-docker.sock";

/// Enable or disable forwarding of the host Docker socket for a VM.
pub fn run(ctx: &Ctx, raw_name: &str, enable: bool) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    let cfg = ctx.config_for_vm(&name)?;
    crate::api::require_backend(&cfg)?;
    if enable {
        validate_guest(ctx, &name)?;
        let ip = crate::api::require_running(&cfg, &name)?;
        host_socket()?;
        let previous_access = ctx.state.conf_value(&name, "DOCKER_ACCESS", "no")?;
        if let Err(error) = enable_with_rollback(
            &previous_access,
            |value| ctx.state.set_conf_key(&name, "DOCKER_ACCESS", value),
            || start_forward(ctx, &cfg, &name, &ip),
        ) {
            stop_forward(&ctx.state, &name);
            return Err(error);
        }
        crate::logging::audit(
            "host_docker_access_enabled",
            &name,
            "ssh_unix_socket_forward",
        );
        println!("Host Docker access enabled for {name}.");
        println!("Inside the guest, run: export DOCKER_HOST=unix://{GUEST_SOCKET}");
    } else {
        ctx.state.set_conf_key(&name, "DOCKER_ACCESS", "no")?;
        stop_forward(&ctx.state, &name);
        remove_guest_socket(ctx, &name);
        crate::logging::audit("host_docker_access_disabled", &name, "");
        println!("Host Docker access disabled for {name}.");
    }
    Ok(0)
}

fn validate_guest(ctx: &Ctx, name: &str) -> Result<()> {
    let os = ctx.state.conf_value(name, "OS", &ctx.cfg.default_os)?;
    if crate::platform::GuestOs::parse(&os) != Some(crate::platform::GuestOs::Linux) {
        bail!("host Docker socket forwarding currently requires a Linux guest");
    }
    Ok(())
}

/// Resolve the selected Docker context and accept only a real Unix socket.
/// TCP endpoints and non-Docker Unix endpoints are rejected.
//
// The forward target is a Unix socket by definition (both ends of the
// forwarding tunnel); verifying the file type needs the Unix
// `FileTypeExt`, so non-Unix hosts fail closed (house pattern of
// `fsx::windows`).
#[cfg(unix)]
pub fn host_socket() -> Result<PathBuf> {
    let output = Command::new("docker")
        .args([
            "context",
            "inspect",
            "--format",
            "{{.Endpoints.docker.Host}}",
        ])
        .output()
        .context("cannot inspect the active Docker context (is Docker installed?)")?;
    if !output.status.success() {
        bail!(
            "docker context inspect failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let endpoint = String::from_utf8(output.stdout)?.trim().to_string();
    let path = parse_endpoint(&endpoint)?;
    let metadata = fs::metadata(&path)
        .with_context(|| format!("Docker socket is unavailable: {}", path.display()))?;
    if !metadata.file_type().is_socket() {
        bail!("Docker endpoint is not a Unix socket: {}", path.display());
    }
    Ok(path)
}

/// Fail closed: the host side of the Docker forward must be a Unix socket;
/// there is no Windows counterpart for this feature yet.
#[cfg(not(unix))]
pub fn host_socket() -> Result<PathBuf> {
    bail!(
        "host Docker socket forwarding requires a Unix host socket; \
         Windows hosts are not supported yet"
    )
}

#[cfg(unix)]
fn parse_endpoint(endpoint: &str) -> Result<PathBuf> {
    let Some(path) = endpoint.strip_prefix("unix://") else {
        bail!(
            "Docker context endpoint must be a local Unix socket; refusing to forward '{endpoint}'"
        );
    };
    if !path.ends_with("docker.sock") {
        bail!("Docker context endpoint does not name docker.sock; refusing to forward it");
    }
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        bail!("Docker context socket path must be absolute; refusing to forward it");
    }
    if path.to_string_lossy().chars().any(char::is_control) {
        bail!("Docker context socket path contains control characters; refusing to forward it");
    }
    Ok(path)
}

/// Whether Docker socket forwarding is enabled in the VM metadata.
pub fn enabled(ctx: &Ctx, name: &str) -> bool {
    ctx.state
        .conf_value(name, "DOCKER_ACCESS", "no")
        .is_ok_and(|v| access_enabled(&v))
}

fn access_enabled(value: &str) -> bool {
    value == "yes"
}

fn enable_with_rollback(
    previous_access: &str,
    mut write_access: impl FnMut(&str) -> Result<()>,
    start: impl FnOnce() -> Result<()>,
) -> Result<()> {
    write_access("yes")?;
    if let Err(error) = start() {
        let _ = write_access(previous_access);
        return Err(error);
    }
    Ok(())
}

/// Start SSH remote StreamLocal forwarding from the guest socket to the host
/// Docker socket. `ExitOnForwardFailure` prevents a silent half-configured VM.
pub fn start_forward(ctx: &Ctx, cfg: &crate::config::Config, name: &str, ip: &str) -> Result<()> {
    if !enabled(ctx, name) {
        return Ok(());
    }
    validate_guest(ctx, name)?;
    let host = host_socket()?;
    let user = ctx
        .state
        .conf_value(name, "SSH_USER", &cfg.default_ssh_user)?;
    let target = format!("{user}@{ip}");
    // `mkdir` is shell-free and the guest path is a fixed constant. OpenSSH
    // creates the socket in the guest; mode 0600 keeps it guest-user scoped.
    let setup = Command::new("ssh")
        .args(crate::ssh::ssh_opts(&ctx.state, name))
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"])
        .arg(&target)
        .args(["mkdir", "-p", "/tmp"])
        .status()
        .context("could not prepare the guest for Docker socket forwarding")?;
    if !setup.success() {
        bail!("SSH setup for host Docker forwarding failed ({setup})");
    }

    stop_forward(&ctx.state, name);
    let forward_spec = format!("{GUEST_SOCKET}:{}", host.display());
    let mut child = Command::new("ssh")
        .args(crate::ssh::ssh_opts(&ctx.state, name))
        .args(forwarding_args(&forward_spec))
        .arg(&target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("could not start SSH Docker socket forwarding")?;
    let record = ForwardRecord {
        pid: child.id(),
        target,
        spec: forward_spec,
    };
    if let Err(error) = write_forward_pid(ctx, name, &record) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    // Give SSH a moment to authenticate and request the remote socket. Surface
    // failures immediately instead of reporting a working access path.
    thread::sleep(Duration::from_millis(500));
    if !forward_matches(&record) {
        let _ = child.kill();
        let _ = child.wait();
        remove_forward_pid(ctx, name);
        bail!("SSH Docker socket forwarding exited; check guest StreamLocal forwarding support");
    }
    Ok(())
}

fn forwarding_args(spec: &str) -> Vec<String> {
    [
        "-N",
        "-o",
        "BatchMode=yes",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "StreamLocalBindUnlink=yes",
        "-o",
        "StreamLocalBindMask=0177",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
        "-R",
        spec,
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn pid_path(state: &crate::state::State, name: &str) -> PathBuf {
    state.dir.join(format!("{name}.docker-forward.pid"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ForwardRecord {
    pid: u32,
    target: String,
    spec: String,
}

impl ForwardRecord {
    fn encode(&self) -> String {
        format!("{}\n{}\n{}\n", self.pid, self.target, self.spec)
    }

    fn parse(src: &str) -> Option<Self> {
        let mut lines = src.lines();
        let pid = lines.next()?.parse().ok()?;
        let target = lines.next()?.to_string();
        let spec = lines.next()?.to_string();
        if target.is_empty() || !spec.starts_with(&format!("{GUEST_SOCKET}:")) {
            return None;
        }
        Some(Self { pid, target, spec })
    }
}

fn write_forward_pid(ctx: &Ctx, name: &str, record: &ForwardRecord) -> Result<()> {
    crate::fsx::write_atomic(&pid_path(&ctx.state, name), &record.encode(), 0o600)
}

fn remove_forward_pid(ctx: &Ctx, name: &str) {
    let _ = fs::remove_file(pid_path(&ctx.state, name));
}

fn process_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

/// Whether a recorded SSH forwarding process is still active for the VM.
pub fn forward_active(state: &crate::state::State, name: &str) -> bool {
    let Ok(src) = fs::read_to_string(pid_path(state, name)) else {
        return false;
    };
    ForwardRecord::parse(&src).is_some_and(|record| forward_matches(&record))
}

/// Stop the recorded SSH forwarding process, if one is active.
pub fn stop_forward(state: &crate::state::State, name: &str) {
    let path = pid_path(state, name);
    if let Ok(src) = fs::read_to_string(&path)
        && let Some(record) = ForwardRecord::parse(&src)
        && forward_matches(&record)
    {
        // PID reuse is checked against the executable, exact remote socket
        // specification, and destination before signaling.
        let _ = Command::new("kill").arg(record.pid.to_string()).status();
    }
    let _ = fs::remove_file(path);
}

fn forward_matches(record: &ForwardRecord) -> bool {
    if !process_alive(record.pid) {
        return false;
    }
    Command::new("ps")
        .args(["-p", &record.pid.to_string(), "-o", "command="])
        .output()
        .is_ok_and(|output| matches_command(record, &String::from_utf8_lossy(&output.stdout)))
}

fn matches_command(record: &ForwardRecord, cmd: &str) -> bool {
    let executable = cmd.split_whitespace().next().unwrap_or_default();
    let executable = executable.rsplit('/').next().unwrap_or(executable);
    executable == "ssh"
        && cmd.contains(&format!("-R {}", record.spec))
        && cmd.split_whitespace().last() == Some(record.target.as_str())
}

fn remove_guest_socket(ctx: &Ctx, name: &str) {
    if let Ok(cfg) = ctx.config_for_vm(name)
        && let Some(ip) = crate::api::vm_ip(&cfg, name)
        && let Ok(user) = ctx
            .state
            .conf_value(name, "SSH_USER", &cfg.default_ssh_user)
    {
        let _ = Command::new("ssh")
            .args(crate::ssh::ssh_opts(&ctx.state, name))
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5"])
            .arg(format!("{user}@{ip}"))
            .args(["rm", "-f", GUEST_SOCKET])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Stop Docker socket forwarding and remove its guest socket.
pub fn stop(ctx: &Ctx, name: &str) {
    stop_forward(&ctx.state, name);
    remove_guest_socket(ctx, name);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn accepts_only_unix_docker_socket_contexts() {
        assert_eq!(
            parse_endpoint("unix:///tmp/docker.sock").unwrap(),
            PathBuf::from("/tmp/docker.sock")
        );
        assert!(parse_endpoint("tcp://127.0.0.1:2375").is_err());
        assert!(parse_endpoint("unix:///tmp/other.sock").is_err());
        assert!(parse_endpoint("unix://relative/docker.sock").is_err());
    }

    #[test]
    fn guest_socket_is_fixed_and_vm_scoped() {
        assert_eq!(GUEST_SOCKET, "/tmp/vmcrate-docker.sock");
    }

    #[test]
    fn ssh_configuration_keeps_the_requested_remote_socket_forward() {
        let spec = format!("{GUEST_SOCKET}:/var/run/docker.sock");
        let output = Command::new("ssh")
            .arg("-G")
            .args(forwarding_args(&spec))
            .arg("user@127.0.0.1")
            .output()
            .expect("ssh is required by vmcrate");
        assert!(output.status.success());
        let config = String::from_utf8_lossy(&output.stdout);
        assert!(
            config
                .lines()
                .any(|line| line == format!("remoteforward {GUEST_SOCKET} /var/run/docker.sock")),
            "ssh -G did not retain the requested remote forwarding: {config}"
        );
    }

    #[test]
    fn forwarding_is_opt_in_and_fails_closed_for_unknown_metadata() {
        assert!(!access_enabled("no"));
        assert!(!access_enabled(""));
        assert!(!access_enabled("true"));
        assert!(access_enabled("yes"));
    }

    #[test]
    fn failed_enable_restores_previous_access_value() {
        let mut stored_access = "yes".to_string();
        let previous_access = stored_access.clone();
        let result = enable_with_rollback(
            &previous_access,
            |value| {
                stored_access = value.to_string();
                Ok(())
            },
            || Err(anyhow::anyhow!("forward failed")),
        );
        assert!(result.is_err());
        assert_eq!(stored_access, "yes");
    }

    #[test]
    fn forward_pid_must_match_ssh_executable_socket_and_target() {
        let record = ForwardRecord {
            pid: 42,
            target: "admin@192.0.2.10".into(),
            spec: "/tmp/vmcrate-docker.sock:/run/docker.sock".into(),
        };
        assert_eq!(ForwardRecord::parse(&record.encode()), Some(record.clone()));
        assert!(matches_command(
            &record,
            "/usr/bin/ssh -N -R /tmp/vmcrate-docker.sock:/run/docker.sock admin@192.0.2.10"
        ));
        assert!(!matches_command(
            &record,
            "/usr/bin/other -N -R /tmp/vmcrate-docker.sock:/run/docker.sock admin@192.0.2.10"
        ));
        assert!(!matches_command(
            &record,
            "/usr/bin/ssh -N -R /tmp/vmcrate-docker.sock:/other.sock admin@192.0.2.10"
        ));
        assert!(!matches_command(
            &record,
            "/usr/bin/ssh -N -R /tmp/vmcrate-docker.sock:/run/docker.sock admin@192.0.2.11"
        ));
    }
}
