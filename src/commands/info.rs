//! `info` — one VM's facts in a single view: os, image, state, ip, resources,
//! mounts, secrets. The read-only counterpart of `ps` (the per-VM `info`
//! verb half of the VM-tool command core).

use crate::ctx::Ctx;
use anyhow::Result;

/// Print the recorded and live facts for one VM.
pub fn run(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    let cfg = ctx.config_for_vm(&name)?;

    let os = ctx.state.conf_value(&name, "OS", &cfg.default_os)?;
    let image = ctx.state.conf_value(&name, "BASE_IMAGE", "")?;
    let cpu = ctx.state.conf_value(&name, "CPU", "-")?;
    let mem = ctx.state.conf_value(&name, "MEMORY_MB", "-")?;
    let disk = ctx.state.conf_value(&name, "DISK_GB", "-")?;
    let ssh_user = ctx.state.conf_value(&name, "SSH_USER", "-")?;
    let state = crate::api::vm_state(&cfg, &name).unwrap_or_default();
    let ip = if state == "running" {
        crate::api::vm_ip(&cfg, &name).unwrap_or_default()
    } else {
        String::new()
    };

    println!("vm:      {name}");
    println!("os:      {os}");
    println!("image:   {image}");
    if state.is_empty() {
        println!("state:   missing (run: vmcrate doctor --name {name})");
    } else {
        println!("state:   {state}");
    }
    println!("ip:      {}", if ip.is_empty() { "-" } else { &ip });
    println!("cpu/mem: {cpu} / {mem}MiB");
    println!("disk:    {disk}GB");
    println!("ssh:     {ssh_user}@{name} (key: sandbox identity)");
    println!(
        "docker:  {}",
        if crate::commands::docker::enabled(ctx, &name) {
            if state == "running" {
                if crate::commands::docker::forward_active(&ctx.state, &name) {
                    "host access enabled (SSH socket forward active)"
                } else {
                    "host access enabled (SSH socket forward inactive)"
                }
            } else {
                "host access enabled (starts with VM)"
            }
        } else {
            "disabled"
        }
    );

    let mounts = ctx.state.read_mounts(&name);
    if mounts.is_empty() {
        println!("mounts:  none");
    } else {
        let guest = crate::platform::validate_guest_os(&os).ok();
        if let Some(guest) = &guest {
            println!("guest mount root: {}", guest.mount_root());
        }
        println!("mounts:");
        for m in mounts {
            let flags = if m.flags.is_empty() {
                String::new()
            } else {
                format!(" ({})", m.flags)
            };
            match &guest {
                Some(guest) => println!(
                    "  - {} -> {}{}  (guest: {})",
                    m.alias,
                    m.host,
                    flags,
                    guest.guest_mount_path(&m.alias)
                ),
                None => println!("  - {} -> {}{}", m.alias, m.host, flags),
            }
        }
    }

    match crate::secrets::list_checked(&ctx.state, &name) {
        Ok(secrets) => {
            println!("secrets: {}", secrets.len());
            if !secrets.is_empty() {
                let names: Vec<String> = secrets.iter().map(|(k, _)| k.clone()).collect();
                println!("  - {}", names.join(", "));
            }
        }
        Err(e) => println!("secrets: unavailable: {e:#}"),
    }
    match crate::oauth::providers_for_checked(&ctx.state, &name) {
        Ok(authorizations) => println!(
            "oauth:   {}",
            if authorizations.is_empty() {
                "none".to_string()
            } else {
                authorizations.join(", ")
            }
        ),
        Err(e) => println!("oauth:   unavailable: {e:#}"),
    }
    let provisioned = std::fs::read_dir(ctx.state.provisioned_dir(&name))
        .map(|entries| entries.filter_map(|e| e.ok()).count())
        .unwrap_or(0);
    println!("provisioned steps: {provisioned}");
    Ok(0)
}
