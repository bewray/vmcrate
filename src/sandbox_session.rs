//! Guest session supervisor adapter. Agent sessions are owned by the guest
//! tmux server while the host runtime owns Tart and the provider bridge.

use crate::commands::run::{AgentKind, AgentLaunchSpec, AgentReadyProbe};
use crate::guest_transport::{ExecLimits, ExecOutput, TartGuestTransport};
use crate::sandbox_runtime::RuntimeClient;
use anyhow::{Context, Result, anyhow, bail};
use std::ffi::OsString;
use std::time::Duration;

const EXEC_TIMEOUT: Duration = Duration::from_secs(30);
const CONFIG_LIMIT: usize = 64 * 1024;

/// Install the deterministic guest-only provider config and launch one pinned
/// agent in a persistent tmux session. Runtime derives private proxy and dummy
/// auth values; no host environment is forwarded. The ephemeral `run_token`
/// reaches the guest only as the `VMCRATE_RUN_TOKEN` env value of the launch
/// command (never in confs, journals, or logs).
#[allow(dead_code)] // staged session supervisor entry
pub fn start(
    runtime: &RuntimeClient,
    spec: &AgentLaunchSpec,
    model: &str,
    guest_port: u16,
    run_token: &str,
) -> Result<()> {
    start_with(runtime, spec, model, guest_port, run_token)
}

/// Worker-side activation variant. It sends guest commands directly to its
/// owned Tart transport, avoiding a request to the worker's own control loop.
#[cfg(unix)]
pub fn start_direct(
    transport: &TartGuestTransport,
    spec: &AgentLaunchSpec,
    model: &str,
    guest_port: u16,
    run_token: &str,
) -> Result<()> {
    start_with(transport, spec, model, guest_port, run_token)
}

trait SessionTransport {
    fn exec_session(
        &self,
        argv: &[OsString],
        input: Option<&[u8]>,
        limits: ExecLimits,
    ) -> Result<ExecOutput>;
    fn attach_session(&self, argv: &[OsString]) -> Result<std::process::ExitStatus>;
}

impl SessionTransport for RuntimeClient {
    fn exec_session(
        &self,
        argv: &[OsString],
        input: Option<&[u8]>,
        limits: ExecLimits,
    ) -> Result<ExecOutput> {
        self.exec_guest(argv, input, limits)
    }
    fn attach_session(&self, argv: &[OsString]) -> Result<std::process::ExitStatus> {
        self.exec_interactive_tty(argv)
    }
}

impl SessionTransport for TartGuestTransport {
    fn exec_session(
        &self,
        argv: &[OsString],
        input: Option<&[u8]>,
        limits: ExecLimits,
    ) -> Result<ExecOutput> {
        self.exec(argv, input, limits)
    }
    fn attach_session(&self, argv: &[OsString]) -> Result<std::process::ExitStatus> {
        self.exec_interactive_tty(argv)
    }
}

fn start_with<T: SessionTransport>(
    runtime: &T,
    spec: &AgentLaunchSpec,
    model: &str,
    guest_port: u16,
    run_token: &str,
) -> Result<()> {
    validate_spec(spec, model, guest_port)?;
    // The run token is the only host-minted ephemeral value handed to the
    // guest. Lowercase hex only, so the shell fragment below cannot be
    // manipulated by the value itself.
    if run_token.len() != 64 || !run_token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("agent launch requires a 64-character hexadecimal run token");
    }
    let config = codex_config(model, guest_port)?;
    if config.len() > CONFIG_LIMIT {
        bail!("guest agent configuration exceeds the size limit");
    }
    let path = "/home/admin/.codex/config.toml";
    let script = "import json,os,sys; d=json.load(sys.stdin); p=d['path']; directory=os.path.dirname(p); os.makedirs(directory, mode=0o700, exist_ok=True); os.path.islink(directory) and sys.exit('CODEX_HOME must not be a symlink'); os.chmod(directory,0o700); fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|getattr(os,'O_NOFOLLOW',0),0o600); f=os.fdopen(fd,'w',encoding='utf-8'); f.write(d['content']); f.close(); os.chmod(p,0o600)";
    let payload = serde_json::to_vec(&serde_json::json!({"path":path,"content":config}))?;
    let output = exec(
        runtime,
        &["sudo", "-n", "python3", "-c", script],
        Some(&payload),
        4096,
        4096,
    )?;
    ensure_success(output, "write guest agent configuration")?;

    let quoted = spec
        .argv
        .iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ");
    let command = format!(
        "exec env HOME=/home/admin CODEX_HOME=/home/admin/.codex VMCRATE_BROKER_DUMMY_KEY=vmcrate-dummy VMCRATE_RUN_TOKEN={run_token} HTTP_PROXY=http://127.0.0.1:{guest_port} HTTPS_PROXY=http://127.0.0.1:{guest_port} NO_PROXY=127.0.0.1,localhost {quoted}"
    );
    let output = exec(
        runtime,
        &[
            "sudo",
            "-n",
            "-u",
            "admin",
            "--",
            "tmux",
            "new-session",
            "-d",
            "-s",
            &spec.session_id,
            "-c",
            spec.cwd
                .to_str()
                .ok_or_else(|| anyhow!("agent cwd is not UTF-8"))?,
            &command,
        ],
        None,
        16 * 1024,
        16 * 1024,
    )?;
    ensure_success(output, "start tmux agent session")?;
    if !is_running_with(runtime, spec)? {
        bail!("guest tmux session started but the pinned agent process did not remain alive");
    }
    Ok(())
}

pub fn is_running(runtime: &RuntimeClient, spec: &AgentLaunchSpec) -> Result<bool> {
    is_running_with(runtime, spec)
}

#[cfg(unix)]
pub fn is_running_direct(runtime: &TartGuestTransport, spec: &AgentLaunchSpec) -> Result<bool> {
    is_running_with(runtime, spec)
}

fn is_running_with<T: SessionTransport>(runtime: &T, spec: &AgentLaunchSpec) -> Result<bool> {
    validate_spec(spec, "model", 1)?;
    let output = exec(
        runtime,
        &[
            "sudo",
            "-n",
            "-u",
            "admin",
            "--",
            "tmux",
            "list-panes",
            "-t",
            &spec.session_id,
            "-F",
            "#{pane_dead} #{pane_current_command}",
        ],
        None,
        4096,
        4096,
    )?;
    if !output.status.success() {
        return Ok(false);
    }
    let state = String::from_utf8_lossy(&output.stdout);
    Ok(state.lines().any(|line| line.starts_with("0 ")))
}

pub fn attach(runtime: &RuntimeClient, spec: &AgentLaunchSpec) -> Result<i32> {
    validate_spec(spec, "model", 1)?;
    if !is_running(runtime, spec)? {
        bail!("agent session is not running; completed sessions are not resumed");
    }
    let status = runtime.attach_session(&[
        "sudo".into(),
        "-n".into(),
        "-u".into(),
        "admin".into(),
        "--".into(),
        "tmux".into(),
        "attach-session".into(),
        "-t".into(),
        spec.session_id.clone().into(),
    ])?;
    exit_code(status)
}

/// Unix convention for signal-terminated sessions (128 + signal). Windows
/// exit statuses always carry a plain exit code, so the std-only fallback is
/// exact there.
#[cfg(unix)]
fn exit_code(status: std::process::ExitStatus) -> Result<i32> {
    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

#[cfg(not(unix))]
fn exit_code(status: std::process::ExitStatus) -> Result<i32> {
    Ok(status.code().unwrap_or(128))
}

// This path is consumed by guest tmux, not by the Windows/macOS/Linux host.
// Match slash-delimited POSIX components and refuse non-canonical spellings;
// this is a lexical check, not a claim about symlinks in the guest.
fn is_posix_run_workspace(cwd: &str, run_id: &str) -> bool {
    let Some(cwd) = cwd.strip_prefix('/') else {
        return false;
    };
    let mut parts = cwd.split('/');
    let required = ["var", "lib", "vmcrate", "workspaces", run_id];
    required.into_iter().all(|part| parts.next() == Some(part))
        && parts.all(|part| {
            !matches!(part, "" | "." | "..")
                && !part
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte == b'\\')
        })
}

fn validate_spec(spec: &AgentLaunchSpec, model: &str, guest_port: u16) -> Result<()> {
    if spec.agent != AgentKind::Codex {
        bail!("OpenCode session provider configuration is not yet admitted");
    }
    if spec.ready_probe != AgentReadyProbe::CodexVersion {
        bail!("agent readiness probe does not match Codex");
    }
    if spec.argv.len() != 1 || spec.argv[0] != "/usr/local/bin/codex" {
        bail!("agent argv does not match the pinned Codex executable");
    }
    if spec.session_id != format!("vmcrate-{}", spec.run_id)
        || spec.run_id.len() != 32
        || !spec.run_id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        bail!("agent session identifier is not bound to its run ID");
    }
    let guest_cwd = spec
        .cwd
        .to_str()
        .ok_or_else(|| anyhow!("agent cwd is not UTF-8"))?;
    if !is_posix_run_workspace(guest_cwd, &spec.run_id) {
        bail!("agent cwd is outside the private run workspace");
    }
    if model.is_empty()
        || model.len() > 128
        || model.bytes().any(|b| b.is_ascii_control())
        || guest_port == 0
    {
        bail!("invalid provider model or guest broker port");
    }
    Ok(())
}

fn codex_config(model: &str, guest_port: u16) -> Result<String> {
    let mut root = toml::map::Map::new();
    root.insert("model".into(), model.into());
    root.insert("model_provider".into(), "vmcrate".into());
    let mut provider = toml::map::Map::new();
    provider.insert("name".into(), "vmcrate host broker".into());
    provider.insert(
        "base_url".into(),
        format!("http://127.0.0.1:{guest_port}/v1").into(),
    );
    provider.insert("env_key".into(), "VMCRATE_BROKER_DUMMY_KEY".into());
    provider.insert("wire_api".into(), "responses".into());
    provider.insert("requires_openai_auth".into(), false.into());
    provider.insert("supports_websockets".into(), false.into());
    let mut providers = toml::map::Map::new();
    providers.insert("vmcrate".into(), toml::Value::Table(provider));
    root.insert("model_providers".into(), toml::Value::Table(providers));
    toml::to_string(&toml::Value::Table(root)).context("cannot serialize Codex provider config")
}

fn exec<T: SessionTransport>(
    runtime: &T,
    argv: &[&str],
    input: Option<&[u8]>,
    stdout: usize,
    stderr: usize,
) -> Result<ExecOutput> {
    let argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
    runtime.exec_session(
        &argv,
        input,
        ExecLimits {
            timeout: EXEC_TIMEOUT,
            max_stdin_bytes: CONFIG_LIMIT,
            max_stdout_bytes: stdout,
            max_stderr_bytes: stderr,
        },
    )
}

fn ensure_success(output: ExecOutput, action: &str) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr);
    bail!("cannot {action}: {} ({})", detail.trim(), output.status)
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> AgentLaunchSpec {
        AgentLaunchSpec {
            run_id: "0123456789abcdef0123456789abcdef".into(),
            agent: AgentKind::Codex,
            argv: vec!["/usr/local/bin/codex".into()],
            cwd: "/var/lib/vmcrate/workspaces/0123456789abcdef0123456789abcdef".into(),
            session_id: "vmcrate-0123456789abcdef0123456789abcdef".into(),
            ready_probe: AgentReadyProbe::CodexVersion,
        }
    }

    #[test]
    fn session_spec_is_run_bound_and_codex_config_uses_only_dummy_auth() {
        validate_spec(&spec(), "fixture-model", 32768).unwrap();
        let config = codex_config("fixture-model", 32768).unwrap();
        assert!(config.contains("http://127.0.0.1:32768/v1"));
        assert!(config.contains("VMCRATE_BROKER_DUMMY_KEY"));
        assert!(config.contains("wire_api = \"responses\""));
        assert!(!config.contains("sk-"));
    }

    struct UntouchedTransport;

    impl SessionTransport for UntouchedTransport {
        fn exec_session(
            &self,
            _argv: &[OsString],
            _input: Option<&[u8]>,
            _limits: ExecLimits,
        ) -> Result<ExecOutput> {
            panic!("invalid workspace must be rejected before any guest command");
        }

        fn attach_session(&self, _argv: &[OsString]) -> Result<std::process::ExitStatus> {
            panic!("invalid workspace must be rejected before guest attachment");
        }
    }

    #[test]
    fn session_spec_checks_guest_posix_components_not_host_path_rules() {
        let mut value = spec();
        let root = value.cwd.to_str().unwrap().to_string();
        value.cwd = format!("{root}/checked/out").into();
        validate_spec(&value, "fixture-model", 32768).unwrap();
        for cwd in [
            format!("{root}-sibling"),
            format!("{root}/../different-run"),
            format!("{root}/./child"),
            format!("{root}//child"),
            format!("{root}/"),
            format!("{root}/invalid\\separator"),
            r"C:\var\lib\vmcrate\workspaces\0123456789abcdef0123456789abcdef".into(),
            root.trim_start_matches('/').into(),
        ] {
            value.cwd = cwd.into();
            let err = start_with(
                &UntouchedTransport,
                &value,
                "fixture-model",
                32768,
                &"0".repeat(64),
            )
            .unwrap_err();
            assert_eq!(
                err.to_string(),
                "agent cwd is outside the private run workspace"
            );
        }
    }

    #[test]
    fn session_spec_rejects_arbitrary_program_or_workspace() {
        let mut value = spec();
        value.argv[0] = "/tmp/host-provided-program".into();
        assert!(validate_spec(&value, "fixture-model", 32768).is_err());
        value = spec();
        value.cwd = "/tmp/project".into();
        assert!(validate_spec(&value, "fixture-model", 32768).is_err());
    }
}
