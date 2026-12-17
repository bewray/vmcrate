//! Command implementations. Every command returns an exit code.

pub mod build;
pub mod compose;
pub mod cp;
pub mod create;
pub mod delegate;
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
/// Restart a stopped or running VM.
pub mod restart;
pub mod run;
pub mod runs;
pub mod secret;
pub mod start;
pub mod sync;
pub mod tui;

use crate::cli::Cmd;
use crate::ctx::Ctx;
use crate::operation_journal::{Action as JournalAction, Intent as JournalIntent};
use crate::operation_lock::{AdmissionMode, OperationLocks};
use anyhow::Result;
use std::sync::atomic::{AtomicBool, Ordering::AcqRel};

/// Dedup flag for [`warn_deprecated_backend_alias`]: one notice per process
/// (M1.4). A single CLI invocation touches the backend axis at a couple of
/// dispatch sites (the journal intent, then the command itself); without the
/// dedup each would print the deprecation notice.
static WARNED_BACKEND_ALIAS: AtomicBool = AtomicBool::new(false);

/// M1.4: `--backend` is the deprecated alias of `--driver` — spell the flag
/// `--driver`; values are unchanged (tart, vetu, hyperv, micro). One notice
/// per process.
pub fn warn_deprecated_backend_alias() {
    if !WARNED_BACKEND_ALIAS.swap(true, AcqRel) {
        crate::ui::warn(
            "the --backend flag is deprecated; use --driver (same values: tart, vetu, hyperv, micro)",
        );
    }
}

/// Parse one `--driver`/`--backend` value (the create/init backend axis).
fn parse_driver_value(value: &str) -> Result<crate::backends::BackendKind> {
    // a backend removed with the microVM runtime (R0.4c) fails closed with
    // the specific removal message
    if let Some(message) = crate::backends::BackendKind::removed_backend_error(value) {
        anyhow::bail!("{message}");
    }
    crate::backends::BackendKind::parse(value).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown driver '{value}' (expected tart, vetu, hyperv, or micro; \
             avf and qemu are reserved)"
        )
    })
}

/// Resolve the create/init backend axis: `--driver` is the primary spelling,
/// `--backend` the deprecated alias (warns once per process). Passing both is
/// a clap conflict; the explicit check keeps non-CLI callers fail-closed.
/// `None` when neither flag was given (the process config decides).
pub fn resolve_driver_flag(
    driver: &Option<String>,
    backend: &Option<String>,
) -> Result<Option<crate::backends::BackendKind>> {
    match (driver, backend) {
        (Some(_), Some(_)) => {
            anyhow::bail!("--driver and --backend are the same option; pass only --driver")
        }
        (Some(value), None) => Ok(Some(parse_driver_value(value)?)),
        (None, Some(value)) => {
            warn_deprecated_backend_alias();
            Ok(Some(parse_driver_value(value)?))
        }
        (None, None) => Ok(None),
    }
}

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
        parent_process_id(),
        executable
            .as_deref()
            .unwrap_or(std::path::Path::new("<unavailable>"))
            .display(),
        identity.as_deref().unwrap_or("unavailable")
    );
}

/// Parent pid for the breadcrumb above. std has no `getppid`, so non-Unix
/// hosts report `0` (= unknown); this is an observability value only, never
/// a gate.
#[cfg(unix)]
fn parent_process_id() -> u32 {
    // SAFETY: plain getpid-family query with no preconditions. Real parent
    // pids are non-negative, so the sign cast never loses information.
    unsafe { libc::getppid() as u32 }
}

#[cfg(not(unix))]
fn parent_process_id() -> u32 {
    0
}

/// Refuse explicit host mount requests before configuration or state setup.
#[doc(hidden)]
pub fn preflight_host_mount_request(cmd: &Cmd) -> Result<()> {
    use crate::cli::MountAction;
    match cmd {
        Cmd::Create { mounts, .. } if !mounts.is_empty() => {
            crate::security::require_host_mount_admission()
        }
        Cmd::Mount {
            action: Some(MountAction::Add { .. }),
            ..
        }
        | Cmd::Sync { .. } => crate::security::require_host_mount_admission(),
        _ => Ok(()),
    }
}

/// Dispatch a CLI command through admission, locking, and journaling.
pub fn dispatch(ctx: &Ctx, cmd: Cmd) -> Result<i32> {
    preflight_host_mount_request(&cmd)?;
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
            name,
            driver,
            backend,
            sandbox,
            ..
        } => {
            let name = ctx.normalize_name(name)?;
            let kind = if let Some(profile) = sandbox.as_deref() {
                crate::sandboxes::resolve(profile, &ctx.cfg)?.backend
            } else {
                resolve_driver_flag(driver, backend)?.unwrap_or(ctx.cfg.backend)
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
        Cmd::Rm { name, .. } => Some((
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
        Cmd::Create { name, .. } => {
            let mut plan = exclusive();
            plan.1.push(ctx.normalize_name(name)?);
            Some(plan)
        }
        Cmd::Build { .. } | Cmd::Pull { .. } => Some(exclusive()),

        Cmd::Start { name, .. }
        | Cmd::Stop { name }
        | Cmd::Restart { name, .. }
        | Cmd::Sync { name } => Some(per_vm(name)?),
        Cmd::Delegate { vm, .. } => Some(per_vm(vm)?),
        Cmd::Policy { action } => Some(per_vm(match action {
            crate::cli::PolicyAction::Allow { name, .. }
            | crate::cli::PolicyAction::Revoke { name, .. } => name,
        })?),
        Cmd::Rm { name, .. } => Some(per_vm(name)?),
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
        Cmd::Init { driver, backend } => {
            let selected = resolve_driver_flag(&driver, &backend)?;
            init::run(ctx, selected)
        }
        Cmd::Create {
            name,
            driver,
            backend,
            sandbox,
            image,
            os,
            user,
            pass,
            cpu,
            memory,
            disk,
            rosetta,
            gui,
            mounts,
        } => create::run(
            ctx,
            create::CreateOpts {
                name: Some(name),
                backend: resolve_driver_flag(&driver, &backend)?,
                sandbox,
                exact_name: false,
                image,
                os,
                user,
                pass,
                cpu,
                memory,
                disk,
                rosetta,
                gui,
                mounts,
            },
        ),
        Cmd::Start {
            name,
            gui,
            headless,
        } => start::run(ctx, &name, gui, headless),
        Cmd::Run {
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
            json: _,
        } => run::run(
            ctx,
            run::RunOpts {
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
        ),
        Cmd::Attach { name } => run::attach_named(ctx, &name),
        Cmd::Ssh { name } => remote::ssh(ctx, &name),
        Cmd::Exec { name, command } => remote::exec(ctx, &name, command),
        Cmd::Keyinstall { name } => remote::keyinstall(ctx, &name),
        Cmd::Mount { name, action } => mount::run(ctx, &name, action),
        Cmd::Ip { name } => remote::ip_cmd(ctx, &name),
        Cmd::Stop { name } => lifecycle::stop(ctx, &name),
        Cmd::Delegate {
            vm,
            digest,
            cmd,
            cpu,
            memory,
            idem,
        } => delegate::run(ctx, &vm, &digest, &cmd, cpu, memory, &idem),
        Cmd::Restart {
            name,
            gui,
            headless,
        } => restart::run(ctx, &name, gui, headless),
        Cmd::Rm { name, force } => lifecycle::rm(ctx, Some(name), force),
        Cmd::Logs { name } => logs::run(ctx, &name),
        Cmd::Tui {
            refresh,
            vm,
            no_color,
        } => tui::run(ctx, refresh, vm, no_color),
        Cmd::Events {
            vm,
            kind,
            grep,
            since,
            limit,
            json,
        } => events::run(ctx, vm, kind, grep, since, limit, json),
        Cmd::Info { name } => info::run(ctx, &name),
        Cmd::State { .. } => anyhow::bail!("explicit state preparation must bypass state startup"),
        Cmd::SshConfig { .. } => {
            anyhow::bail!("explicit SSH config preview must bypass state startup")
        }
        Cmd::Doctor {
            name: Some(name),
            state_root: None,
        } => doctor::run(ctx, &name),
        Cmd::Doctor { .. } => {
            anyhow::bail!("doctor state-root inspection must bypass state startup")
        }
        Cmd::Cp {
            source,
            destination,
        } => cp::run(ctx, &source, &destination),
        Cmd::Ps => ps::run(ctx),
        Cmd::Sandboxes { json } => {
            let entries = crate::sandboxes::catalog(&ctx.cfg);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({"sandboxes": entries}))?
                );
            } else {
                println!(
                    // HOST is 17 wide: the widest label ("macOS/Linux") must
                    // not shift AVAILABLE off the header column.
                    "{:<22} {:<9} {:<7} {:<17} {:<9} CAPABILITIES",
                    "NAME", "BACKEND", "GUEST", "HOST", "AVAILABLE"
                );
                for e in entries {
                    let caps = [
                        ("gui", e.capabilities.gui),
                        ("rosetta", e.capabilities.rosetta),
                        ("host_mounts", e.capabilities.host_mounts),
                        ("docker_forward", e.capabilities.docker_forward),
                        ("managed_networking", e.capabilities.managed_networking),
                        ("nested_virt", e.capabilities.nested_virt),
                        ("snapshots", e.capabilities.snapshots),
                    ]
                    .into_iter()
                    .filter_map(|(name, value)| value.then_some(name))
                    .collect::<Vec<_>>()
                    .join(",");
                    println!(
                        "{:<22} {:<9} {:<7} {:<17} {:<9} {}",
                        e.name,
                        e.backend,
                        e.guest,
                        e.host,
                        if e.available { "yes" } else { "no" },
                        caps
                    );
                    if let Some(reason) = e.reason {
                        println!("  {reason}");
                    }
                }
            }
            Ok(0)
        }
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
        Cmd::Skills { action } => {
            let skills = crate::skills::builtin_skills()?;
            match action {
                crate::cli::SkillsAction::List { json } => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&crate::skills::catalog_document(
                                &skills
                            ))?
                        );
                    } else {
                        println!("NAME\tVERSION\tFILES\tHASH\tDESCRIPTION");
                        for s in &skills {
                            println!(
                                "{}\t{}\t{}\t{}\t{}",
                                s.id, s.version, s.file_count, s.hash, s.description
                            );
                        }
                    }
                }
                crate::cli::SkillsAction::Show { name, json } => {
                    let skill = skills
                        .iter()
                        .find(|s| s.id == name)
                        .ok_or_else(|| anyhow::anyhow!("unknown built-in skill '{name}'"))?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&crate::skills::catalog_document(
                                std::slice::from_ref(skill)
                            ))?
                        );
                    } else {
                        println!(
                            "{} v{}\n{}\n{} ({} files)",
                            skill.id,
                            skill.version,
                            skill.description,
                            skill.hash,
                            skill.file_count
                        );
                    }
                }
            }
            Ok(0)
        }
        Cmd::Kits { action } => {
            let kits = crate::agent_kit::builtin_kits()?;
            match action {
                crate::cli::KitsAction::List { json } => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&crate::agent_kit::catalog_document(
                                &kits
                            ))?
                        );
                    } else {
                        println!("NAME\tVERSION\tAGENT\tIMAGE\tCAPABILITIES\tDESCRIPTION");
                        for kit in &kits {
                            println!(
                                "{}\t{}\t{}\t{}\t{}\t{}",
                                kit.id,
                                kit.version,
                                kit.agent,
                                kit.image_digest,
                                kit.required_capabilities.join(","),
                                kit.description
                            );
                        }
                    }
                }
                crate::cli::KitsAction::Show { name, json } => {
                    let kit = kits
                        .iter()
                        .find(|kit| kit.id == name)
                        .ok_or_else(|| anyhow::anyhow!("unknown built-in agent kit '{name}'"))?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&crate::agent_kit::catalog_document(
                                std::slice::from_ref(kit)
                            ))?
                        );
                    } else {
                        println!("NAME\tVERSION\tAGENT\tIMAGE\tCAPABILITIES\tDESCRIPTION");
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            kit.id,
                            kit.version,
                            kit.agent,
                            kit.image_digest,
                            kit.required_capabilities.join(","),
                            kit.description
                        );
                    }
                }
            }
            Ok(0)
        }
        Cmd::Runs { action } => runs::run(ctx, action),
    }
}

#[cfg(all(test, windows))]
mod journal_admission_tests {
    use super::*;
    use crate::backends::BackendKind;
    use crate::config::{Config, SecretPolicy};
    use crate::state::State;
    use clap::Parser;
    use std::io::ErrorKind;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct EmptyFixtureRoot(PathBuf);

    impl Drop for EmptyFixtureRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn windows_journal_refusal_precedes_lifecycle_dispatch() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "windows-journal-dispatch-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&path).expect("create an exclusive, fresh fixture root");
        let root = EmptyFixtureRoot(path);
        assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 0);
        let cfg = Config {
            tart_bin: String::new(),
            vetu_bin: String::new(),
            micro_bin: String::new(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Avf,
            locale: crate::i18n::Locale::default(),
            vm_name_prefix: "sandbox-".into(),
            image_macos: String::new(),
            image_linux: String::new(),
            default_os: "linux".into(),
            default_ssh_user: String::new(),
            default_ssh_password: String::new(),
            default_cpu: "1".into(),
            default_memory_mb: "1024".into(),
            default_disk_gb: "8".into(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: vec![],
            ip_wait_seconds: 1,
            secret_patterns: vec![],
            secret_policy: SecretPolicy::Deny,
            secret_scan_depth: 1,
            ssh_config_sync: false,
            state_dir: root.0.clone(),
            oauth_raw: Default::default(),
        };
        let ctx = Ctx {
            state: State::with_prefix(cfg.state_dir.clone(), &cfg.vm_name_prefix),
            cfg,
        };
        let command = crate::cli::Cli::try_parse_from([
            "vmcrate", "create", "one", "--driver", "avf", "--user", "fixture",
        ])
        .unwrap()
        .cmd;
        let name = ctx.normalize_name("one").unwrap();
        assert!(!ctx.state.conf_file(&name).exists());
        assert_eq!(ctx.config_for_vm(&name).unwrap().backend, BackendKind::Avf);
        let Cmd::Create {
            driver,
            backend,
            sandbox,
            ..
        } = &command
        else {
            panic!("expected create fixture");
        };
        assert!(sandbox.is_none());
        // Explicit --driver avf is reserved, independent of any per-VM
        // config, even if the journal guard ever regresses.
        let selected = resolve_driver_flag(driver, backend).unwrap().unwrap();
        assert_eq!(selected, BackendKind::Avf);
        let selection_error = crate::backends::select(selected)
            .err()
            .expect("AVF must stay reserved");
        assert!(selection_error.to_string().contains("backend 'avf'"));

        let journal_error = dispatch_journaled(&ctx, command).unwrap_err();
        assert_eq!(
            journal_error
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            ErrorKind::Unsupported
        );
        assert!(
            journal_error
                .to_string()
                .contains("not supported on Windows")
        );
        assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 0);
    }
}
