//! vmcrate — sandboxed VM manager for AI agents (thin binary over the library).
//!
//! The library root (`vmcrate::`) is the public API surface; implementation
//! details live in `pub(crate)` modules — the gogpu/wgpu layering.

use clap::Parser;
use vmcrate::{cli, commands, ctx, logging, ui};

fn main() {
    std::process::exit(run());
}

/// Returns the process exit code; errors are printed in exactly one place.
fn run() -> i32 {
    let cli = cli::Cli::parse();
    match execute_command(cli.cmd, cli.verbose, cli.quiet) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            1
        }
    }
}

fn execute_command(cmd: cli::Cmd, verbose: u8, quiet: bool) -> anyhow::Result<i32> {
    if matches!(
        &cmd,
        cli::Cmd::Run { plan: false, .. } | cli::Cmd::Runs { .. }
    ) {
        commands::run::require_private_run_storage()?;
    }
    let cmd = match cmd {
        cli::Cmd::SshConfig {
            action:
                cli::SshConfigAction::Preview {
                    home,
                    state_root,
                    vm,
                },
        } => return commands::doctor::preview_windows_ssh_config(&home, &state_root, &vm),
        cli::Cmd::State {
            action: cli::StateAction::Prepare { state_root, record },
        } => {
            return Ok(commands::doctor::prepare_explicit_state_root(
                &state_root,
                record,
            ));
        }
        cli::Cmd::Doctor {
            name: None,
            state_root: Some(path),
        } => {
            return Ok(commands::doctor::print_state_root(&path));
        }
        cli::Cmd::Doctor {
            name: None,
            state_root: None,
        }
        | cli::Cmd::Doctor {
            name: Some(_),
            state_root: Some(_),
        } => {
            anyhow::bail!("doctor expects exactly one of --name and --state-root");
        }
        cli::Cmd::SandboxRuntime { config } => {
            commands::runtime_breadcrumb("main.hidden_command");
            return commands::serve_sandbox_runtime(&config);
        }
        other => other,
    };
    if matches!(&cmd, cli::Cmd::Oauth { .. }) {
        commands::oauth::require_private_host_storage()?;
    }
    commands::preflight_host_mount_request(&cmd)?;
    let read_only_plan = matches!(&cmd, cli::Cmd::Run { plan: true, .. });
    let ctx = if read_only_plan {
        ctx::Ctx::from_env_read_only()?
    } else {
        ctx::Ctx::from_env()?
    };
    // Operator-plane logging: stderr level comes from the flags, the full
    // debug stream and the audit trail go to files under the state dir. A
    // broken file layer must not kill the command — degrade with a warning.
    if !read_only_plan && let Err(e) = logging::init(verbose, quiet, &ctx.cfg.state_dir) {
        ui::warn(format!("file logging is disabled: {e:#}"));
    }
    let _root = tracing::info_span!("vmcrate").entered();
    // the interface locale is fixed once — every later message looks it up
    vmcrate::i18n::init(ctx.cfg.locale);
    tracing::debug!("dispatching command");
    if read_only_plan
        && let cli::Cmd::Run {
            agent,
            kit,
            provider,
            workspace,
            name,
            reuse,
            detach,
            profile,
            policy,
            trusted,
            skills,
            plan: _,
            json,
        } = cmd
    {
        if reuse || detach {
            anyhow::bail!(
                "--plan cannot be combined with --reuse or --detach (run would attach or start a VM)"
            );
        }
        return commands::run::print_plan(
            &ctx,
            commands::run::RunOpts {
                agent,
                kit,
                provider,
                workspace,
                name,
                reuse,
                detach,
                profile,
                policy,
                trusted,
                skills,
            },
            json,
        );
    }
    commands::dispatch(&ctx, cmd)
}

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    use super::execute_command;
    use clap::Parser;
    use vmcrate::cli::{Cli, Cmd};

    #[cfg(not(unix))]
    #[test]
    fn oauth_dispatch_refuses_before_context_startup() {
        for args in [
            vec!["vmcrate", "oauth", "demo"],
            vec!["vmcrate", "oauth", "demo", "login", "fake-provider"],
            vec!["vmcrate", "oauth", "demo", "logout", "fake-provider"],
        ] {
            let command = Cli::try_parse_from(args).unwrap();
            let error = super::execute_command(command.cmd, 0, true).unwrap_err();
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::Unsupported
            );
        }
    }

    #[test]
    fn doctor_requires_exactly_one_scope() {
        assert!(Cli::try_parse_from(["vmcrate", "doctor"]).is_err());
        assert!(Cli::try_parse_from(["vmcrate", "doctor", "--name", "guest"]).is_ok());
        assert!(Cli::try_parse_from(["vmcrate", "doctor", "--state-root", "explicit"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "vmcrate",
                "doctor",
                "--name",
                "guest",
                "--state-root",
                "explicit"
            ])
            .is_err()
        );
    }

    #[test]
    fn ssh_config_preview_requires_two_explicit_authorities_and_an_exact_name() {
        let flags = [
            "--home",
            "fake-home",
            "--state-root",
            "fake-state",
            "--vm",
            "guest",
        ];
        let command = ["vmcrate", "ssh-config", "preview"];
        for missing in [0, 2, 4] {
            let args = command
                .into_iter()
                .chain(flags.into_iter().enumerate().filter_map(|(index, value)| {
                    (!(missing..=missing + 1).contains(&index)).then_some(value)
                }));
            assert!(Cli::try_parse_from(args).is_err());
        }
        let preview = Cli::try_parse_from(command.into_iter().chain(flags)).unwrap();
        #[cfg(not(windows))]
        {
            let error = execute_command(preview.cmd, 0, true).unwrap_err();
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::Unsupported
            );
        }
        #[cfg(windows)]
        assert!(matches!(preview.cmd, Cmd::SshConfig { .. }));
    }

    #[test]
    fn state_prepare_requires_explicit_scope() {
        assert!(Cli::try_parse_from(["vmcrate", "state"]).is_err());
        assert!(Cli::try_parse_from(["vmcrate", "state", "prepare"]).is_err());
        assert!(Cli::try_parse_from(["vmcrate", "state", "prepare", "--record"]).is_err());
        let parsed = Cli::try_parse_from([
            "vmcrate",
            "state",
            "prepare",
            "--state-root",
            "explicit",
            "--record",
        ])
        .unwrap();
        assert!(matches!(
            parsed.cmd,
            Cmd::State {
                action: vmcrate::cli::StateAction::Prepare { record: true, .. }
            }
        ));
        assert!(
            Cli::try_parse_from(["vmcrate", "state", "prepare", "--state-root", "explicit"])
                .is_ok()
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn state_prepare_returns_unsupported_without_startup() {
        for record in [false, true] {
            let command = Cmd::State {
                action: vmcrate::cli::StateAction::Prepare {
                    state_root: "explicit".into(),
                    record,
                },
            };
            assert_eq!(execute_command(command, 0, false).unwrap(), 2);
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn state_root_doctor_returns_unsupported_without_startup() {
        let command = Cmd::Doctor {
            name: None,
            state_root: Some("explicit".into()),
        };
        assert_eq!(execute_command(command, 0, false).unwrap(), 2);
    }

    #[cfg(not(unix))]
    #[test]
    fn persisted_run_dispatch_refuses_before_context_startup() {
        for args in [
            vec!["vmcrate", "runs", "list"],
            vec!["vmcrate", "runs", "delete", "demo", "--force"],
            vec![
                "vmcrate",
                "run",
                "--agent",
                "codex",
                "--workspace",
                "fixture",
                "--name",
                "demo",
            ],
        ] {
            let command = Cli::try_parse_from(args).unwrap();
            let error = super::execute_command(command.cmd, 0, true).unwrap_err();
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::Unsupported
            );
        }
    }
}
