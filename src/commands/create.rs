//! `create` — clone the base image into a new VM + initial mounts.

use crate::api;
use crate::ctx::Ctx;
use crate::i18n;
use crate::security;
use crate::ui;
use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::path::Path;

/// Options used to create a VM and its initial mounts.
#[derive(Default)]
pub struct CreateOpts {
    /// Requested VM name.
    pub name: Option<String>,
    /// Driver override.
    pub backend: Option<crate::backends::BackendKind>,
    /// Sandbox profile whose guest and driver settings apply.
    pub sandbox: Option<String>,
    /// The name is already final (compose projects carry their own prefix) —
    /// skip the global prefix normalisation.
    pub exact_name: bool,
    /// Image to clone; defaults to the configured image for the guest OS.
    pub image: Option<String>,
    /// Guest OS override.
    pub os: Option<String>,
    /// SSH user for the guest.
    pub user: Option<String>,
    /// SSH password stored in VM metadata.
    pub pass: Option<String>,
    /// Virtual CPU count.
    pub cpu: Option<String>,
    /// Memory size in MiB.
    pub memory: Option<String>,
    /// Disk size in GiB.
    pub disk: Option<String>,
    /// Enable Rosetta support when supported by the guest.
    pub rosetta: bool,
    /// Request a graphical guest.
    pub gui: bool,
    /// Host mounts to attach after cloning.
    pub mounts: Vec<String>,
}

/// Create a VM from the resolved image and requested configuration.
pub fn run(ctx: &Ctx, o: CreateOpts) -> Result<i32> {
    if !o.mounts.is_empty() {
        security::require_host_mount_admission()?;
    }
    let profile = o
        .sandbox
        .as_deref()
        .map(|name| crate::sandboxes::resolve(name, &ctx.cfg))
        .transpose()?;
    // M1.4: --driver and a sandbox profile may be combined only when they
    // agree — the profile implies its driver (micro-linux => micro).
    if let (Some(profile), Some(kind)) = (profile, o.backend)
        && profile.backend != kind
    {
        bail!(
            "--driver '{}' does not match sandbox profile '{}' (it runs on the '{}' driver)",
            kind.as_conf(),
            profile.name,
            profile.backend.as_conf()
        );
    }
    let mut selected_cfg = ctx.cfg.clone();
    if let Some(kind) = profile.map(|p| p.backend).or(o.backend) {
        selected_cfg.backend = kind;
        selected_cfg.default_os = match selected_cfg.backend {
            crate::backends::BackendKind::Vetu | crate::backends::BackendKind::Micro => "linux",
            _ => "macos",
        }
        .to_string();
    }
    let cfg = &selected_cfg;
    let Some(raw) = o.name else {
        bail!("provide a name: vmcrate create <name>");
    };
    let name = if o.exact_name {
        security::check_vm_name(&raw)?;
        raw.clone()
    } else {
        ctx.normalize_name(&raw)?
    };
    // state the final name up front: short names gain the configured prefix,
    // and every later command (start/ssh/rm) accepts the short form back
    if !o.exact_name && raw != name {
        ui::info(i18n::t_params(
            "create.prefix_note",
            &[
                ("raw", raw.as_str()),
                ("name", name.as_str()),
                ("prefix", cfg.vm_name_prefix.as_str()),
            ],
        ));
    }
    let os_raw = profile
        .map(|p| p.guest.as_conf().to_string())
        .or(o.os)
        .unwrap_or_else(|| cfg.default_os.clone());
    let rosetta = o.rosetta || profile.is_some_and(|p| p.rosetta_required);
    let user = o.user.unwrap_or_else(|| cfg.default_ssh_user.clone());
    let pass = o.pass.unwrap_or_else(|| cfg.default_ssh_password.clone());
    let cpu = o.cpu.unwrap_or_else(|| cfg.default_cpu.clone());
    let mem = o.memory.unwrap_or_else(|| cfg.default_memory_mb.clone());
    let disk = o.disk.unwrap_or_else(|| cfg.default_disk_gb.clone());
    // fail closed on the values that travel further: the user lands in ssh
    // targets and the expect script, conf values must stay single-line
    // KEY=value entries (the name itself was validated above)
    security::check_ssh_user(&user)?;
    security::check_conf_value("SSH_PASSWORD", &pass)?;
    validate_positive_integer("--cpu", &cpu, "vCPU")?;
    validate_positive_integer("--memory", &mem, "MiB")?;
    validate_disk_gb(&disk)?;
    let guest = crate::platform::validate_guest_os(&os_raw)?;
    let os = guest.as_conf().to_string();
    // the backend capability gate comes before any state is created
    api::guest_supported(cfg, guest)?;
    // and before any pull/clone: the host OS must be able to run the backend
    api::backend_host_supported_for_kind(cfg, cfg.backend)?;
    // No --image: take the per-OS default, so `--os linux` no longer clones
    // the macOS image (the old independent-defaults bug).
    let image = match o.image {
        Some(img) => {
            if let Some(hint) = image_family_hint(&img)
                && hint != guest
            {
                ui::warn(format!(
                    "image '{img}' does not look like a {os} image — continuing anyway"
                ));
            }
            img
        }
        None => cfg.image_for(guest).to_string(),
    };
    // the image is stored as a conf value — same single-line rule
    security::check_conf_value("BASE_IMAGE", &image)?;
    if security::check_vm_name(&image).is_ok()
        && ctx.state.conf_file(&image).is_file()
        && api::vm_backend_kind(cfg, &image)? != cfg.backend
    {
        bail!(
            "local image VM '{image}' belongs to backend '{}'; cross-backend cloning is unsupported",
            api::vm_backend_kind(cfg, &image)?.as_conf()
        );
    }
    if rosetta && !guest.supports_rosetta() {
        ui::warn(i18n::t("create.rosetta_warn"));
    }
    api::require_backend(cfg)?;

    // parse and validate mounts BEFORE cloning — never leave a half-dead VM
    let specs = crate::mounts::parse_mount_specs(&o.mounts)?;
    crate::mounts::check_alias_collisions(&specs)?;
    let requested_mounts: Vec<_> = specs
        .iter()
        .map(|s| crate::state::Mount {
            host: s.host.clone(),
            alias: s.alias.clone(),
            flags: s.flags.clone(),
        })
        .collect();
    api::validate_features(
        cfg,
        false,
        if rosetta { "yes" } else { "no" },
        &requested_mounts,
    )?;
    for s in &specs {
        security::check_mount(cfg, Path::new(&s.host), &s.flags)?;
    }

    // an OCI reference missing locally gets pulled (registry images are compressed)
    if image.contains(':') && !api::vm_exists(cfg, &image)? {
        ui::info(i18n::t_params("create.pulling", &[("image", &image)]));
        api::pull(cfg, &image)?;
    }

    if api::vm_exists(cfg, &name)? {
        bail!(i18n::t_params("create.vm_exists", &[("name", &name)]));
    }
    api::clone(cfg, &image, &name)?;

    // the new VM disk size (tart only grows disks — shrinking is reported as a warn)
    if let Err(e) = api::set_disk_size(cfg, &name, &disk) {
        ui::warn(i18n::t_params(
            "create.disk_warn",
            &[
                ("disk", &disk),
                ("name", &name),
                ("error", &format!("{e:#}")),
            ],
        ));
    }

    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    kv.insert("BACKEND".to_string(), cfg.backend.as_conf().to_string());
    // M1.4: the machine mode (full VM vs microVM) travels in the conf so
    // `ps` and the TUI display it without probing the backend. The sandbox
    // profile pins its own mode; otherwise the driver decides.
    let mode = profile
        .map(|p| p.mode)
        .unwrap_or_else(|| crate::sandboxes::VmMode::for_backend(cfg.backend));
    kv.insert("MODE".to_string(), mode.as_conf().to_string());
    kv.insert("BASE_IMAGE".to_string(), image.clone());
    kv.insert("OS".to_string(), os.clone());
    kv.insert("SSH_USER".to_string(), user);
    kv.insert("SSH_PASSWORD".to_string(), pass);
    kv.insert("CPU".to_string(), cpu.clone());
    kv.insert("MEMORY_MB".to_string(), mem.clone());
    kv.insert("DISK_GB".to_string(), disk.clone());
    if o.gui {
        kv.insert("GUI".to_string(), "yes".to_string());
    }
    if rosetta && guest == crate::platform::GuestOs::Linux {
        kv.insert("ROSETTA".to_string(), "yes".to_string());
    }
    kv.insert("CREATED".to_string(), created_timestamp());
    ctx.state.write_conf(&name, &kv)?;
    // create the empty mounts file
    std::fs::write(ctx.state.mounts_file(&name), "")?;

    for s in &specs {
        crate::mounts::add_mount(cfg, &ctx.state, &name, &s.host, Some(&s.alias), &s.flags)?;
    }

    ui::info(i18n::t_params(
        "create.done",
        &[
            ("name", &name),
            ("image", &image),
            ("os", &os),
            ("cpu", &cpu),
            ("mem", &mem),
            ("disk", &disk),
        ],
    ));
    ui::info(i18n::t_params("create.next_hint", &[("name", &name)]));
    // the clone never owns the base: an OCI image stays in the local cache, a
    // local source VM stays in tart — rm removes only this clone
    ui::info(i18n::t_params(
        "create.base_kept",
        &[("image", &image), ("name", &name)],
    ));
    Ok(0)
}

/// Best-effort guest-family hint from the image name (cirruslabs-style tags).
/// Unrecognised names return None — no mismatch warning is printed for those.
fn image_family_hint(image: &str) -> Option<crate::platform::GuestOs> {
    let lower = image.to_lowercase();
    const MACOS_MARKERS: &[&str] = &["macos", "sequoia", "tahoe", "sonoma", "ventura", "monterey"];
    const LINUX_MARKERS: &[&str] = &[
        "ubuntu",
        "debian",
        "fedora",
        "arch",
        "almalinux",
        "rocky",
        "gentoo",
        "nixos",
        "opensuse",
        "kali",
    ];
    if MACOS_MARKERS.iter().any(|m| lower.contains(m)) {
        Some(crate::platform::GuestOs::Macos)
    } else if LINUX_MARKERS.iter().any(|m| lower.contains(m)) {
        Some(crate::platform::GuestOs::Linux)
    } else {
        None
    }
}

/// CPU and memory are positive integer quantities understood by the backend.
fn validate_positive_integer(flag: &str, value: &str, unit: &str) -> Result<()> {
    if value.parse::<u32>().ok().is_none_or(|parsed| parsed == 0) {
        bail!("{flag} '{value}': expected a positive integer in {unit}");
    }
    Ok(())
}

/// --disk: a positive integer number of GB (for `tart set --disk-size`).
fn validate_disk_gb(s: &str) -> Result<()> {
    if s.parse::<u32>().ok().is_none_or(|parsed| parsed == 0) {
        bail!("--disk '{s}': expected a size in GB as a positive integer (e.g. 60)");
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
    use crate::mounts::parse_mount_specs;

    #[test]
    fn mount_spec_parsing() {
        // the paths must exist — create temporary ones
        let dir = std::env::temp_dir().join(format!("vmcrate-spec-{}", std::process::id()));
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
        let dir = std::env::temp_dir().join(format!("vmcrate-spec2-{}", std::process::id()));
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
        assert!(validate_disk_gb("0").is_err());
        assert!(validate_disk_gb("").is_err());
        assert!(validate_disk_gb("60GB").is_err());
        assert!(validate_disk_gb("-5").is_err());
        assert!(validate_disk_gb("6 0").is_err());
    }

    #[test]
    fn resource_values_must_be_positive_integers() {
        for value in ["1", "4", "4096"] {
            assert!(validate_positive_integer("--cpu", value, "vCPU").is_ok());
        }
        for value in ["", "0", "4.5", "4GB", "-1", "4294967296"] {
            assert!(validate_positive_integer("--memory", value, "MiB").is_err());
        }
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

    #[test]
    fn image_family_hint_recognises_known_families() {
        use crate::platform::GuestOs;
        assert_eq!(
            image_family_hint("ghcr.io/cirruslabs/macos-tahoe-base:latest"),
            Some(GuestOs::Macos)
        );
        assert_eq!(
            image_family_hint("ghcr.io/cirruslabs/ubuntu:latest"),
            Some(GuestOs::Linux)
        );
        assert_eq!(
            image_family_hint("ghcr.io/cirruslabs/debian:12"),
            Some(GuestOs::Linux)
        );
        // unknown families stay silent — no false mismatch warnings
        assert_eq!(image_family_hint("registry.local/custom-vm:v2"), None);
    }
}
