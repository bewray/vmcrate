//! `create` — clone the base image into a new VM + initial mounts.

use crate::ctx::Ctx;
use crate::security;
use crate::tart;
use crate::ui;
use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Default)]
pub struct CreateOpts {
    pub name: Option<String>,
    pub image: Option<String>,
    pub os: Option<String>,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub cpu: Option<String>,
    pub memory: Option<String>,
    pub disk: Option<String>,
    pub rosetta: bool,
    pub mounts: Vec<String>,
}

/// A mount spec after parsing "PATH[:ALIAS][:ro][:sanitize]".
struct MountSpec {
    host: String,
    alias: String,
    flags: String,
}
pub fn run(ctx: &Ctx, o: CreateOpts) -> Result<i32> {
    let cfg = &ctx.cfg;
    let Some(name) = o.name else {
        bail!("provide a name: tartctl create <name>");
    };
    let name = ctx.norm_name(&name);
    let image = o.image.unwrap_or_else(|| cfg.default_image.clone());
    let os = o.os.unwrap_or_else(|| cfg.default_os.clone());
    let user = o.user.unwrap_or_else(|| cfg.default_ssh_user.clone());
    let pass = o.pass.unwrap_or_else(|| cfg.default_ssh_password.clone());
    let cpu = o.cpu.unwrap_or_else(|| cfg.default_cpu.clone());
    let mem = o.memory.unwrap_or_else(|| cfg.default_memory_mb.clone());
    let disk = o.disk.unwrap_or_else(|| cfg.default_disk_gb.clone());
    validate_disk_gb(&disk)?;
    let guest = crate::platform::validate_guest_os(&os)?;
    let os = guest.as_conf().to_string();
    if o.rosetta && !guest.supports_rosetta() {
        ui::warn("--rosetta only makes sense for Linux guests (--os linux) — the flag is ignored");
    }
    tart::require_tart(cfg)?;

    // parse and validate mounts BEFORE cloning — never leave a half-dead VM
    let specs = parse_mount_specs(&o.mounts)?;
    for s in &specs {
        security::check_mount(&ctx.cfg, Path::new(&s.host), &s.flags)?;
    }

    // an OCI reference missing locally gets pulled (registry images are compressed)
    if image.contains(':') && !tart::vm_exists(cfg, &image)? {
        ui::info(format!(
            "pulling the base image {image} (the first pull may take a while)..."
        ));
        tart::pull(cfg, &image)?;
    }

    if tart::vm_exists(cfg, &name)? {
        bail!("VM '{name}' already exists (see tart list)");
    }
    tart::clone(cfg, &image, &name)?;

    // the new VM disk size (tart only grows disks — shrinking is reported as a warn)
    if let Err(e) = tart::set_disk_size(cfg, &name, &disk) {
        ui::warn(format!(
            "cannot set the disk size to {disk}GB for '{name}': {e:#} — the VM keeps the base image size"
        ));
    }

    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    kv.insert("BASE_IMAGE".to_string(), image.clone());
    kv.insert("OS".to_string(), os.clone());
    kv.insert("SSH_USER".to_string(), user);
    kv.insert("SSH_PASSWORD".to_string(), pass);
    kv.insert("CPU".to_string(), cpu.clone());
    kv.insert("MEMORY_MB".to_string(), mem.clone());
    kv.insert("DISK_GB".to_string(), disk.clone());
    if o.rosetta && guest == crate::platform::GuestOs::Linux {
        kv.insert("ROSETTA".to_string(), "yes".to_string());
    }
    kv.insert("CREATED".to_string(), created_timestamp());
    ctx.state.write_conf(&name, &kv)?;
    // create the empty mounts file (bash: : >"$(mounts_file)")
    std::fs::write(ctx.state.mounts_file(&name), "")?;

    for s in &specs {
        crate::mounts::add_mount(
            &ctx.cfg,
            &ctx.state,
            &name,
            &s.host,
            Some(&s.alias),
            &s.flags,
        )?;
    }

    ui::info(format!(
        "VM '{name}' created from '{image}' (os={os}, cpu={cpu}, mem={mem}MB, disk={disk}GB)"
    ));
    ui::info(format!(
        "next: tartctl up {name}   # add mounts with: tartctl mount {name} add <folder>"
    ));
    Ok(0)
}

/// Parse the repeatable `--mount PATH[:ALIAS][:ro][:sanitize]` option.
fn parse_mount_specs(specs: &[String]) -> Result<Vec<MountSpec>> {
    let mut out = Vec::new();
    for spec in specs {
        if spec.is_empty() {
            continue;
        }
        let mut parts: Vec<&str> = spec.split(':').collect();
        let mut flag_tokens: Vec<&str> = Vec::new();
        while matches!(parts.last(), Some(&"ro") | Some(&"sanitize")) {
            flag_tokens.insert(0, parts.pop().unwrap());
        }
        let flags = flag_tokens.join(",");
        let (host, alias) = match parts.len() {
            1 => (parts[0], ""),
            2 => (parts[0], parts[1]),
            _ => bail!(
                "mount '{spec}': ':' in the path is not supported (format: PATH[:ALIAS][:ro][:sanitize])"
            ),
        };
        if !Path::new(host).is_dir() {
            bail!("mount '{host}': the path does not exist or is not a directory");
        }
        out.push(MountSpec {
            host: host.to_string(),
            alias: alias.to_string(),
            flags,
        });
    }
    Ok(out)
}

/// --disk: an integer number of GB (for `tart set --disk-size`).
fn validate_disk_gb(s: &str) -> Result<()> {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
        bail!("--disk '{s}': expected a size in GB — an integer (e.g. 60)");
    }
    Ok(())
}

/// CREATED timestamp, same format as `date '+%Y-%m-%d %H:%M:%S'` (local time).
fn created_timestamp() -> String {
    jiff::Zoned::now().strftime("%Y-%m-%d %H:%M:%S").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_spec_parsing() {
        // the paths must exist — create temporary ones
        let dir = std::env::temp_dir().join(format!("tartctl-spec-{}", std::process::id()));
        for n in ["a", "b", "c", "d", "e"] {
            std::fs::create_dir_all(dir.join(n)).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().to_string();

        let specs = parse_mount_specs(&[
            p("a"),
            format!("{}:ali", p("b")),
            format!("{}:mnt:ro", p("c")),
        ])
        .unwrap();
        assert_eq!(specs[0].host, p("a"));
        assert!(specs[0].alias.is_empty() && specs[0].flags.is_empty());
        assert_eq!(specs[1].alias, "ali");
        assert_eq!(specs[2].alias, "mnt");
        assert_eq!(specs[2].flags, "ro");

        // ":ro" without an alias
        let ro = parse_mount_specs(&[format!("{}:ro", p("d"))]).unwrap();
        assert_eq!(ro[0].host, p("d"));
        assert_eq!(ro[0].flags, "ro");

        // more than two ':' — an error
        assert!(parse_mount_specs(&[format!("{}:b:c", p("e"))]).is_err());
        // a non-existent path is an error
        assert!(parse_mount_specs(&["/no/such/dir-xyz".to_string()]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mount_spec_sanitize_flag() {
        let dir = std::env::temp_dir().join(format!("tartctl-spec2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("s");
        std::fs::create_dir_all(&p).unwrap();
        let ps = p.to_string_lossy().to_string();

        let specs = parse_mount_specs(&[format!("{ps}:work:sanitize")]).unwrap();
        assert_eq!(specs[0].alias, "work");
        assert_eq!(specs[0].flags, "sanitize");

        let specs = parse_mount_specs(&[format!("{ps}:ro:sanitize")]).unwrap();
        assert_eq!(specs[0].flags, "ro,sanitize");

        // the "sanitize" slot is taken by the flag now; without it everything is as before
        let specs = parse_mount_specs(&[format!("{ps}:doc")]).unwrap();
        assert_eq!(specs[0].alias, "doc");
        assert!(specs[0].flags.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disk_validation() {
        assert!(validate_disk_gb("60").is_ok());
        assert!(validate_disk_gb("128").is_ok());
        assert!(validate_disk_gb("").is_err());
        assert!(validate_disk_gb("60GB").is_err());
        assert!(validate_disk_gb("-5").is_err());
        assert!(validate_disk_gb("6 0").is_err());
    }

    #[test]
    fn created_format() {
        // CREATED=2026-12-08 00:18:52 — same format as `date '+%Y-%m-%d %H:%M:%S'`
        let s = created_timestamp();
        assert_eq!(s.len(), 19, "{s}");
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[10..11], " ");
        assert_eq!(&s[13..14], ":");
    }
}
