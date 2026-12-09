//! `info` — one VM's facts in a single view: os, image, state, ip, resources,
//! mounts, secrets. The read-only counterpart of `ps` (the per-VM `info`
//! verb half of the VM-tool command core).

use crate::ctx::Ctx;
use anyhow::Result;

pub fn run(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;

    let os = ctx.state.conf_value(&name, "OS", "macos")?;
    let image = ctx.state.conf_value(&name, "BASE_IMAGE", "")?;
    let cpu = ctx.state.conf_value(&name, "CPU", "-")?;
    let mem = ctx.state.conf_value(&name, "MEMORY_MB", "-")?;
    let disk = ctx.state.conf_value(&name, "DISK_GB", "-")?;
    let ssh_user = ctx.state.conf_value(&name, "SSH_USER", "-")?;
    let state = crate::api::vm_state(&ctx.cfg, &name).unwrap_or_default();
    let ip = if state == "running" {
        crate::api::vm_ip(&ctx.cfg, &name).unwrap_or_default()
    } else {
        String::new()
    };

    println!("vm:      {name}");
    println!("os:      {os}");
    println!("image:   {image}");
    println!("state:   {}", if state.is_empty() { "-" } else { &state });
    println!("ip:      {}", if ip.is_empty() { "-" } else { &ip });
    println!("cpu/mem: {cpu} / {mem}MB");
    println!("disk:    {disk}GB");
    println!("ssh:     {ssh_user}@{name} (key: sandbox identity)");

    let mounts = ctx.state.read_mounts(&name);
    if mounts.is_empty() {
        println!("mounts:  none");
    } else {
        println!("mounts:");
        for m in mounts {
            let flags = if m.flags.is_empty() {
                String::new()
            } else {
                format!(" ({})", m.flags)
            };
            println!("  - {} -> {}{}", m.alias, m.host, flags);
        }
    }

    let secrets = crate::secrets::list(&ctx.state, &name);
    println!("secrets: {}", secrets.len());
    if !secrets.is_empty() {
        let names: Vec<String> = secrets.iter().map(|(k, _)| k.clone()).collect();
        println!("  - {}", names.join(", "));
    }
    let authorizations = crate::oauth::providers_for(&ctx.state, &name);
    println!(
        "oauth:   {}",
        if authorizations.is_empty() {
            "none".to_string()
        } else {
            authorizations.join(", ")
        }
    );
    let provisioned = std::fs::read_dir(ctx.state.provisioned_dir(&name))
        .map(|entries| entries.filter_map(|e| e.ok()).count())
        .unwrap_or(0);
    println!("provisioned steps: {provisioned}");
    Ok(0)
}
