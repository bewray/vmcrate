//! Command implementations. Every command returns an exit code.

pub mod build;
pub mod compose;
pub mod cp;
pub mod create;
pub mod docker;
pub mod doctor;
pub mod events;
pub mod info;
pub mod init;
pub mod lifecycle;
pub mod logs;
pub mod mount;
pub mod net;
pub mod oauth;
pub mod os;
pub mod provider;
pub mod provision;
pub mod ps;
pub mod pull;
pub mod remote;
pub mod restart;
pub mod run;
pub mod secret;
pub mod start;
pub mod sync;
pub mod tui;

use crate::cli::Cmd;
use crate::ctx::Ctx;
use crate::operation_journal::{Action as JournalAction, Intent as JournalIntent};
use crate::operation_lock::{AdmissionMode, OperationLocks};
use anyhow::Result;

/// Internal worker entry point used by the binary before normal CLI context
/// initialization. The worker validates its private runtime config directly.
#[doc(hidden)]
pub fn serve_sandbox_runtime(config_path: &std::path::Path) -> Result<i32> {
    runtime_breadcrumb("command_bridge.enter");
    crate::sandbox_runtime::serve(config_path)?;
    Ok(0)
}

/// Temporary startup breadcrumb used to verify which executable owns the
/// hidden worker process. It contains no config or guest data.
#[doc(hidden)]
pub fn runtime_breadcrumb(stage: &str) {
    use sha2::{Digest, Sha256};
    let executable = std::env::current_exe().ok();
    let identity = executable.as_ref().and_then(|path| {
        std::fs::read(path).ok().map(|bytes| {
            let hash = Sha256::digest(bytes);
            hash.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        })
    });
    eprintln!(
        "VMCRATE_RUNTIME_BREADCRUMB stage={stage} pid={} ppid={} exe={} sha256={}",
        std::process::id(),
        unsafe { libc::getppid() },
        executable
            .as_deref()
            .unwrap_or(std::path::Path::new("<unavailable>"))
            .display(),
        identity.as_deref().unwrap_or("unavailable")
    );
}

pub fn dispatch(ctx: &Ctx, cmd: Cmd) -> Result<i32> {
    // The hidden worker is served by the binary before `Ctx` exists (see
    // `main::execute_command`); dispatching it here would run it after full
    // operator-plane initialization, which is the original bug this prevents.
    if matches!(&cmd, Cmd::SandboxRuntime { .. }) {
        anyhow::bail!(
            "the sandbox runtime worker must be served by the vmcrate binary before context initialization, not through commands::dispatch"
        );
    }
    reject_incompatible_managed_vm_action(ctx, &cmd)?;
    if let Some((admission, names)) = operation_lock_plan(ctx, &cmd)? {
        // This is the only acquisition point for CLI commands. Internal
        // *_named helpers stay lock-free so compose/build do not recurse.
        let _locks = OperationLocks::acquire_from_env(&ctx.state, admission, &names)?;
        dispatch_journaled(ctx, cmd)
    } else {
        dispatch_journaled(ctx, cmd)
    }
}

fn reject_incompatible_managed_vm_action(ctx: &Ctx, cmd: &Cmd) -> Result<()> {
    use crate::cli::{ComposeAction, DockerAction, MountAction, NetPairAction};
    let mut targets = Vec::<String>::new();
    let reason: &'static str;
    match cmd {
        Cmd::Start { name, .. } | Cmd::Restart { name, .. } => {
            targets.push(name.clone());
            reason = "start/restart would bypass the sandbox runtime's enforced network boundary";
        }
        Cmd::Ssh { name } | Cmd::Exec { name, .. } | Cmd::Keyinstall { name } => {
            targets.push(name.clone());
            reason = "this command uses the ordinary SSH/IP path; use the sandbox Tart Guest Agent session path";
        }
        Cmd::Cp {
            source,
            destination,
        } => {
            if let Some((name, _)) = source.split_once(':') {
                targets.push(name.to_owned());
            }
            if let Some((name, _)) = destination.split_once(':') {
                targets.push(name.to_owned());
            }
            reason =
                "file copy currently uses ordinary SSH/IP; use the sandbox-aware transfer path";
        }
        Cmd::Mount {
            name,
            action: Some(MountAction::Add { .. } | MountAction::Remove { .. }),
        } => {
            targets.push(name.clone());
            reason = "mount changes are not admitted for managed agent sandboxes";
        }
        Cmd::Docker {
            action: DockerAction::Enable { vm },
        } => {
            targets.push(vm.clone());
            reason = "host Docker authority is not admitted for managed agent sandboxes";
        }
        Cmd::Sync { name } => {
            targets.push(name.clone());
            reason = "network synchronization is not admitted for managed agent sandboxes";
        }
        Cmd::Net {
            action: NetPairAction::Pair { a, b, .. } | NetPairAction::Unpair { a, b },
        } => {
            targets.extend([a.clone(), b.clone()]);
            reason = "guest peer networking is not admitted for managed agent sandboxes";
        }
        Cmd::Compose {
            file,
            env_file,
            action,
        } => {
            let target_specs = match action {
                ComposeAction::Up { .. } | ComposeAction::Restart | ComposeAction::Down => None,
                ComposeAction::Exec { vm, .. } => Some(vec![vm.as_str()]),
                ComposeAction::Net {
                    action: crate::cli::NetAction::Sync,
                } => None,
                _ => return Ok(()),
            };
            let path = match file {
                Some(file) => std::path::PathBuf::from(file),
                None => ["vmcrate-compose.yaml", "vmcrate-compose.yml"]
                    .into_iter()
                    .map(std::path::PathBuf::from)
                    .find(|p| p.is_file())
                    .ok_or_else(|| anyhow::anyhow!("compose file not found"))?,
            };
            let mut warnings = Vec::new();
            let env = crate::envfile::load_env_source(
                &path,
                env_file.as_deref().map(std::path::Path::new),
                &mut warnings,
            )?;
            let project = crate::compose::Compose::load(&path, &env, &mut warnings)?;
            targets = project
                .vms
                .iter()
                .filter(|spec| {
                    target_specs
                        .as_ref()
                        .is_none_or(|names| names.contains(&spec.name.as_str()))
                })
                .map(|spec| project.full_name(&ctx.cfg, spec))
                .collect();
            reason = "compose uses ordinary VM lifecycle/network handlers for owned sandboxes";
        }
        _ => return Ok(()),
    }
    for raw in targets {
        let name = match ctx.normalize_name(&raw) {
            Ok(name) if ctx.state.conf_file(&name).is_file() => name,
            _ => continue,
        };
        let values = ctx.state.read_conf(&name)?;
        if values.contains_key("RUN_ID") {
            return Err(anyhow::anyhow!(
                "{reason}; managed sandbox '{name}' requires sandbox-aware control"
            ));
        }
    }
    Ok(())
}

fn dispatch_journaled(ctx: &Ctx, cmd: Cmd) -> Result<i32> {
    let Some(intent) = journal_intent(ctx, &cmd)? else {
        return dispatch_unlocked(ctx, cmd);
    };
    let record = crate::operation_journal::prepare(&ctx.state, intent)?;
    let result = dispatch_unlocked(ctx, cmd);
    let code = result.as_ref().ok().copied();
    record.finish(code).map_err(|error| {
        anyhow::anyhow!("operation journal finalization failed after command dispatch: {error:#}")
    })?;
    result
}

fn journal_intent(ctx: &Ctx, cmd: &Cmd) -> Result<Option<JournalIntent>> {
    use crate::cli::Cmd;
    let descriptor = match cmd {
        Cmd::Create {
            name: Some(name),
            backend,
            ..
        } => {
            let name = ctx.normalize_name(name)?;
            let kind = match backend.as_deref() {
                Some(raw) => crate::backends::BackendKind::parse(raw)
                    .ok_or_else(|| anyhow::anyhow!("unknown backend '{raw}'"))?,
                None => ctx.cfg.backend,
            };
            Some((JournalAction::Create, name, kind))
        }
        Cmd::Start { name, .. } => Some((
            JournalAction::Start,
            ctx.normalize_name(name)?,
            ctx.config_for_vm(&ctx.normalize_name(name)?)?.backend,
        )),
        Cmd::Stop { name } => Some((
            JournalAction::Stop,
            ctx.normalize_name(name)?,
            ctx.config_for_vm(&ctx.normalize_name(name)?)?.backend,
        )),
        Cmd::Restart { name, .. } => Some((
            JournalAction::Restart,
            ctx.normalize_name(name)?,
            ctx.config_for_vm(&ctx.normalize_name(name)?)?.backend,
        )),
        Cmd::Rm {
            name: Some(name), ..
        } => Some((
            JournalAction::Remove,
            ctx.normalize_name(name)?,
            ctx.config_for_vm(&ctx.normalize_name(name)?)?.backend,
        )),
        _ => None,
    };
    Ok(descriptor.map(|(action, vm, backend)| JournalIntent::new(action, vm, backend)))
}

fn operation_lock_plan(ctx: &Ctx, cmd: &Cmd) -> Result<Option<(AdmissionMode, Vec<String>)>> {
    use crate::cli::{ComposeAction, DockerAction, MountAction, NetAction, NetPairAction};
    let per_vm = |raw: &str| -> Result<(AdmissionMode, Vec<String>)> {
        Ok((AdmissionMode::Shared, vec![ctx.normalize_name(raw)?]))
    };
    let exclusive = || (AdmissionMode::Exclusive, Vec::new());

    let plan = match cmd {
        // Creation and image building can mutate shared Tart/OCI image state
        // as well as VM metadata. Serialize these against all cooperating VM
        // operations until their complete write set has a narrower contract.
        Cmd::Create {
            name: Some(name), ..
        } => {
            let mut plan = exclusive();
            plan.1.push(ctx.normalize_name(name)?);
            Some(plan)
        }
        Cmd::Create { name: None, .. } => None,
        Cmd::Build { .. } | Cmd::Pull { .. } => Some(exclusive()),

        Cmd::Start { name, .. }
        | Cmd::Stop { name }
        | Cmd::Restart { name, .. }
        | Cmd::Sync { name } => Some(per_vm(name)?),
        Cmd::Policy { action } => Some(per_vm(match action {
            crate::cli::PolicyAction::Allow { name, .. }
            | crate::cli::PolicyAction::Revoke { name, .. } => name,
        })?),
        Cmd::Rm {
            name: Some(name), ..
        } => Some(per_vm(name)?),
        Cmd::Rm { name: None, .. } => None,
        Cmd::Mount {
            name,
            action: Some(MountAction::Add { .. } | MountAction::Remove { .. }),
        } => Some(per_vm(name)?),
        Cmd::Docker { action } => {
            let name = match action {
                DockerAction::Enable { vm } | DockerAction::Disable { vm } => vm,
            };
            Some(per_vm(name)?)
        }
        Cmd::Net { action } => {
            let mut names = match action {
                NetPairAction::Pair { a, b, .. } | NetPairAction::Unpair { a, b } => {
                    vec![ctx.normalize_name(a)?, ctx.normalize_name(b)?]
                }
            };
            names.sort();
            names.dedup();
            Some((AdmissionMode::Shared, names))
        }
        // A bulk admission lock avoids duplicating compose selection,
        // profiles, prefix, and build-tag resolution in this dispatcher.
        Cmd::Compose {
            action:
                ComposeAction::Up { .. }
                | ComposeAction::Stop
                | ComposeAction::Restart
                | ComposeAction::Down
                | ComposeAction::Pull
                | ComposeAction::Net {
                    action: NetAction::Sync,
                },
            ..
        } => Some(exclusive()),
        _ => None,
    };
    Ok(plan)
}

fn dispatch_unlocked(ctx: &Ctx, cmd: Cmd) -> Result<i32> {
    match cmd {
        // Non-serving by design: `dispatch` rejects this variant before any
        // lock or journal work. Kept non-panicking so a future internal caller
        // cannot reintroduce the post-init worker.
        Cmd::SandboxRuntime { .. } => anyhow::bail!(
            "the sandbox runtime worker must be served by the vmcrate binary before context initialization"
        ),
        Cmd::Init { backend } => init::run(ctx, backend.as_deref()),
        Cmd::Create {
            name,
            backend,
            image,
            os,
            user,
            pass,
            cpu,
            memory,
            disk,
            rosetta,
            mounts,
        } => create::run(
            ctx,
            create::CreateOpts {
                name,
                backend: backend
                    .map(|value| {
                        crate::backends::BackendKind::parse(&value)
                            .ok_or_else(|| anyhow::anyhow!("unknown backend '{value}'"))
                    })
                    .transpose()?,
                exact_name: false,
                image,
                os,
                user,
                pass,
                cpu,
                memory,
                disk,
                rosetta,
                mounts,
            },
        ),
        Cmd::Start { name, gui } => start::run(ctx, &name, gui),
        Cmd::Run {
            agent,
            provider,
            workspace,
            name,
            reuse,
            detach,
            profile,
            trusted,
        } => run::run(
            ctx,
            run::RunOpts {
                agent,
                provider,
                workspace,
                name,
                reuse,
                detach,
                profile,
                trusted,
            },
        ),
        Cmd::Attach { name } => run::attach_named(ctx, &name),
        Cmd::Ssh { name } => remote::ssh(ctx, &name),
        Cmd::Exec { name, command } => remote::exec(ctx, &name, command),
        Cmd::Keyinstall { name } => remote::keyinstall(ctx, &name),
        Cmd::Mount { name, action } => mount::run(ctx, &name, action),
        Cmd::Ip { name } => remote::ip_cmd(ctx, &name),
        Cmd::Stop { name } => lifecycle::stop(ctx, &name),
        Cmd::Restart {
            name,
            gui,
            headless,
        } => restart::run(ctx, &name, gui, headless),
        Cmd::Rm { name, force } => lifecycle::rm(ctx, name, force),
        Cmd::Logs { name } => logs::run(ctx, &name),
        Cmd::Tui => tui::run(ctx),
        Cmd::Events {
            vm,
            kind,
            grep,
            since,
            limit,
            json,
        } => events::run(ctx, vm, kind, grep, since, limit, json),
        Cmd::Info { name } => info::run(ctx, &name),
        Cmd::Doctor { name } => doctor::run(ctx, &name),
        Cmd::Cp {
            source,
            destination,
        } => cp::run(ctx, &source, &destination),
        Cmd::Ps => ps::run(ctx),
        Cmd::Pull { image } => pull::run(ctx, image),
        Cmd::Provider { action } => provider::run(ctx, action),
        Cmd::Policy { action } => run::policy(ctx, action),
        Cmd::Docker { action } => match action {
            crate::cli::DockerAction::Enable { vm } => docker::run(ctx, &vm, true),
            crate::cli::DockerAction::Disable { vm } => docker::run(ctx, &vm, false),
        },
        Cmd::Sync { name } => sync::run(ctx, &name),
        Cmd::Os { action } => os::run(ctx, action),
        Cmd::Secret { name, action } => secret::run(ctx, &name, action),
        Cmd::Oauth { name, action } => oauth::run(ctx, &name, action),
        Cmd::Provision {
            name,
            scripts,
            force,
            only,
        } => provision::run(ctx, &name, &scripts, force, only.as_deref()),
        Cmd::Net { action } => net::run(ctx, action),
        Cmd::Compose {
            file,
            env_file,
            action,
        } => compose::run(ctx, file.as_deref(), env_file.as_deref(), action),
        Cmd::Build {
            file,
            tag,
            env_file,
        } => build::run(ctx, file.as_deref(), tag.as_deref(), env_file.as_deref()),
    }
}
