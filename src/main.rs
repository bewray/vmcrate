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
    let cmd = match cmd {
        cli::Cmd::SandboxRuntime { config } => {
            commands::runtime_breadcrumb("main.hidden_command");
            return commands::serve_sandbox_runtime(&config);
        }
        other => other,
    };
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
    use super::execute_command;
    use vmcrate::cli::Cmd;

    #[test]
    fn hidden_worker_skips_unrelated_invalid_state_defaults() {
        // If normal Ctx initialization ran first, this path below /dev/null
        // would fail with EINVAL before the worker inspected its config.
        let previous_state_dir = std::env::var_os("VMCRATE_STATE_DIR");
        unsafe {
            std::env::set_var("VMCRATE_STATE_DIR", "/dev/null/vmcrate-invalid-state");
        }
        let error = execute_command(
            Cmd::SandboxRuntime {
                config: std::path::PathBuf::from("/definitely/missing/vmcrate-runtime-config.json"),
            },
            0,
            false,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("runtime worker stage: load private config"));
        unsafe {
            match previous_state_dir {
                Some(value) => std::env::set_var("VMCRATE_STATE_DIR", value),
                None => std::env::remove_var("VMCRATE_STATE_DIR"),
            }
        }
    }
}
