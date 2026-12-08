//! `os` — the guest OS catalog and the OS facts of one VM.

use crate::cli::OsAction;
use crate::ctx::Ctx;
use anyhow::Result;

pub fn run(ctx: &Ctx, action: Option<OsAction>) -> Result<i32> {
    match action.unwrap_or(OsAction::List) {
        OsAction::List => list(ctx),
    }
}

/// `os list` — which guest OSes vmcrate knows and which image each one uses.
pub fn list(ctx: &Ctx) -> Result<i32> {
    println!("GUEST OS  DEFAULT IMAGE                                     ROSETTA  STATUS");
    println!("macos     {:<52} no       supported", ctx.cfg.image_macos);
    println!("linux     {:<52} yes      supported", ctx.cfg.image_linux);
    println!(
        "windows   {:<52} no       reserved (not supported yet)",
        "-"
    );
    Ok(0)
}

/// `os show <vm>` — the OS facts recorded in the VM's `.conf`.
pub fn show(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    let os = ctx.state.conf_value(&name, "OS", "macos")?;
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
