//! Host-admitted delegation into the existing micro backend spawn path.
use crate::{
    api,
    backends::BackendKind,
    ctx::Ctx,
    delegation::DelegationJournal,
    delegation_policy::{DelegationPolicy, DelegationRequest},
};
use anyhow::{Context, Result};
use std::path::PathBuf;

fn policy_path() -> Result<PathBuf> {
    Ok(crate::platform::home_dir().join(".config/vmcrate/delegation.toml"))
}

/// Run a command through the host-admitted delegation path.
pub fn run(
    ctx: &Ctx,
    raw_vm: &str,
    digest: &str,
    command: &str,
    cpu: u32,
    memory: u32,
    idem: &str,
) -> Result<i32> {
    let vm = ctx.normalize_name(raw_vm)?;
    let owner = ctx
        .state
        .read_conf(&vm)?
        .get("RUN_ID")
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "VM '{vm}' has no managed run identity; delegation requires vmcrate run"
            )
        })?;
    let path = policy_path()?;
    let policy = DelegationPolicy::load(&path).with_context(|| {
        format!(
            "delegation policy unavailable; configure {}",
            path.display()
        )
    })?;
    let req = DelegationRequest {
        idempotency_key: idem.into(),
        image_digest: digest.into(),
        // Keep the command as one opaque string; vmicro receives it in the
        // delegation spec and owns any command interpretation.
        cmd: vec![command.to_owned()],
        cpu,
        memory_mb: memory,
        owner_run_id: owner,
    };
    // Refuse inadmissible requests before opening or mutating the journal.
    // In particular, an empty allowlist means every digest is not allowlisted.
    policy.validate_request(&req)?;
    let journal_path = ctx.state.dir.join("delegation-journal.json");
    let journal = DelegationJournal::open(journal_path)?;
    let (spec, lease) = journal.issue(&policy, &req)?;
    let name = lease.micro_id.clone();
    let mut cfg = ctx.cfg.clone();
    cfg.backend = BackendKind::Micro;
    if !api::vm_exists(&cfg, &name)? {
        api::require_backend(&cfg)?;
        api::clone(&cfg, &spec.image_digest, &name)?;
        api::set_resources(
            &cfg,
            &name,
            &spec.cpu.to_string(),
            &spec.memory_mb.to_string(),
        )?;
        crate::backends::micro::set_delegation(&cfg, &name, &spec.owner_run_id, &spec.cmd)?;
        let mut args = api::build_run_args(&cfg, false, "linux", "no", &[], &ctx.state.dir)?;
        args.push(name.clone());
        api::run_detached(&cfg, &args, &ctx.state.log_file(&name))?;
    }
    println!("lease: {}", serde_json::to_string(&lease)?);
    println!("guest socket: {}", lease.guest_socket_path);
    Ok(0)
}

pub(crate) fn stop_owned(ctx: &Ctx, owner: &str) -> Result<()> {
    let mut cfg = ctx.cfg.clone();
    cfg.backend = BackendKind::Micro;
    for name in crate::backends::micro::delegated_for_owner(&cfg, owner)? {
        api::stop_checked(&cfg, &name, std::time::Duration::from_secs(30))?;
    }
    Ok(())
}
