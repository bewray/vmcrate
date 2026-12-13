//! `os` — the guest OS catalog and the OS facts of one VM.

use crate::cli::OsAction;
use crate::ctx::Ctx;
use anyhow::Result;

/// List guest operating systems or show a VM's OS details.
pub fn run(ctx: &Ctx, action: Option<OsAction>) -> Result<i32> {
    match action.unwrap_or(OsAction::List) {
        OsAction::List => list(ctx),
    }
}

/// `os list` — which guest OSes vmcrate knows and which image each one uses.
pub fn list(ctx: &Ctx) -> Result<i32> {
    let kind = ctx.cfg.backend;
    let tart = kind == crate::backends::BackendKind::Tart;
    // macOS guests and Rosetta are a Tart capability; Vetu runs Linux guests
    // only and has no Rosetta.
    let macos_status = if tart {
        "supported".to_string()
    } else {
        format!("unsupported by {}", kind.as_conf())
    };
    println!("backend: {}", ctx.cfg.backend.as_conf());
    println!(
        "GUEST OS  DEFAULT IMAGE                                     ROSETTA  DEFAULT  STATUS"
    );
    println!(
        "macos     {:<52} no       {:<8} {}",
        ctx.cfg.image_macos,
        if ctx.cfg.default_os == "macos" {
            "yes"
        } else {
            "no"
        },
        macos_status
    );
    println!(
        "linux     {:<52} {:<8} {}       supported",
        ctx.cfg.image_linux,
        if tart { "yes" } else { "no" },
        if ctx.cfg.default_os == "linux" {
            "yes"
        } else {
            "no"
        }
    );
    println!(
        "windows   {:<52} no       no       reserved (not supported yet)",
        "-"
    );
    Ok(0)
}

/// `os show <vm>` — the OS facts recorded in the VM's `.conf`.
pub fn show(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    let os = ctx.state.conf_value(&name, "OS", &ctx.cfg.default_os)?;
    let image = ctx.state.conf_value(&name, "BASE_IMAGE", "")?;
    println!("vm: {name}");
    println!("os: {os}");
    println!("image: {image}");
    // The OS comes from the image the disk was cloned from — switching it in
    // place is impossible by definition, say so instead of pretending.
    println!(
        "note: the guest OS is a property of the image and cannot be changed — create a new VM instead"
    );
    Ok(0)
}
