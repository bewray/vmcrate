//! `compose` — orchestrate a multi-VM project from vmcrate-compose.yaml.
//!
//! The adapter reuses the single-VM primitives (create/up/secrets/provision,
//! lifecycle) — compose only adds the plan: ordering, profiles, parallel IP
//! waits. Nothing here invents a second way to create or start a VM.

use crate::cli::{ComposeAction, NetAction};
use crate::compose::Compose;
use crate::ctx::Ctx;
use crate::envfile::EnvSource;
use crate::ui;
use anyhow::{Context as _, Result, anyhow, bail};
use std::path::{Path, PathBuf};
use std::thread;

const DEFAULT_FILES: &[&str] = &["vmcrate-compose.yaml", "vmcrate-compose.yml"];
/// Run a compose action against the selected project file.
pub fn run(
    ctx: &Ctx,
    file: Option<&str>,
    env_file: Option<&str>,
    action: ComposeAction,
) -> Result<i32> {
    let path = match file {
        Some(f) => PathBuf::from(f),
        None => DEFAULT_FILES
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .ok_or_else(|| {
                anyhow!(
                    "no compose file here — expected {} or {} (or pass -f)",
                    DEFAULT_FILES[0],
                    DEFAULT_FILES[1]
                )
            })?,
    };
    let (compose, env, warnings) = load_project(&path, env_file)?;
    for w in &warnings {
        ui::warn(w);
    }
    match action {
        ComposeAction::Config => config(ctx, &compose, &env),
        ComposeAction::Pull => pull(ctx, &compose, &env),
        ComposeAction::Up {
            profiles,
            vms,
            no_provision,
            keep_going,
        } => up(
            ctx,
            &compose,
            &env,
            &profiles,
            &vms,
            no_provision,
            keep_going,
        ),
        ComposeAction::Stop => stop(ctx, &compose),
        ComposeAction::Restart => restart_all(ctx, &compose),
        ComposeAction::Down => down(ctx, &compose),
        ComposeAction::Exec { vm, command } => exec(ctx, &compose, &vm, command),
        ComposeAction::Logs { vm } => logs(ctx, &compose, &vm),
        ComposeAction::Net { action } => net(ctx, &compose, action),
    }
}

/// Load the project: the compose file plus its `.env` (or an explicit
/// --env-file). Warnings come back for the caller to print — the domain
/// layer collects them, the adapter decides how they reach the user.
fn load_project(path: &Path, env_file: Option<&str>) -> Result<(Compose, EnvSource, Vec<String>)> {
    if !path.is_file() {
        bail!(
            "no compose file at {} — create one (see wiki/compose.md) or pass -f",
            path.display()
        );
    }
    let mut warnings = Vec::new();
    let env = crate::envfile::load_env_source(path, env_file.map(Path::new), &mut warnings)?;
    let project = Compose::load(path, &env, &mut warnings)?;
    Ok((project, env, warnings))
}

/// Absolute host path for a relative entry (mounts, provision scripts).
fn abs_path(base: &Path, p: &str) -> String {
    let candidate = Path::new(p);
    if candidate.is_absolute() {
        p.to_string()
    } else {
        base.join(candidate).to_string_lossy().to_string()
    }
}

fn service_config(
    ctx: &Ctx,
    project: &Compose,
    spec: &crate::compose::VmSpec,
) -> crate::config::Config {
    let backend = project.effective_backend(&ctx.cfg, spec);
    let mut cfg = ctx.cfg.clone();
    cfg.backend = backend;
    // An explicit per-service backend override gets that backend's guest OS
    // default when the service leaves `os` unset. Services inheriting the
    // process default keep the user's configured default OS.
    if spec.backend.is_some() && backend != ctx.cfg.backend {
        cfg.default_os = match backend {
            crate::backends::BackendKind::Vetu | crate::backends::BackendKind::Micro => "linux",
            _ => "macos",
        }
        .to_string();
    }
    cfg
}

/// Mount specs keep their PATH[:ALIAS][:flags] syntax; only the host part
/// becomes absolute (paths resolve from the compose file directory). The
/// split here is syntax-only: a relative host does not exist relative to the
/// process CWD, the real validation happens in `add_mount` after the join.
fn absolutize_mounts(base: &Path, specs: &[String]) -> Result<Vec<String>> {
    specs
        .iter()
        .map(|s| {
            let mut parts: Vec<&str> = s.split(':').collect();
            let mut flags: Vec<&str> = Vec::new();
            while matches!(parts.last(), Some(&"ro") | Some(&"sanitize")) {
                flags.insert(0, parts.pop().unwrap());
            }
            if parts.len() > 2 {
                bail!("mount '{s}': ':' in the path is not supported (format: PATH[:ALIAS][:ro][:sanitize])");
            }
            let host = abs_path(base, parts[0]);
            let mut out = match parts.get(1) {
                Some(a) if !a.is_empty() => format!("{host}:{a}"),
                _ => host.clone(),
            };
            if !flags.is_empty() {
                out.push(':');
                out.push_str(&flags.join(","));
            }
            Ok(out)
        })
        .collect()
}

/// The create parameters for one spec: exact name (the project prefix), the
/// resolved image and the absolutized mounts; user/pass come from the config.
fn create_opts(
    project: &Compose,
    ctx: &Ctx,
    spec: &crate::compose::VmSpec,
    os: &str,
    image: &str,
) -> Result<crate::commands::create::CreateOpts> {
    Ok(crate::commands::create::CreateOpts {
        name: Some(project.full_name(&ctx.cfg, spec)),
        backend: Some(project.effective_backend(&ctx.cfg, spec)),
        sandbox: None,
        exact_name: true,
        image: Some(image.to_string()),
        os: Some(os.to_string()),
        user: None,
        pass: None,
        cpu: spec.cpu.clone(),
        memory: spec.memory_mb.clone(),
        disk: spec.disk_gb.clone(),
        rosetta: spec.rosetta,
        gui: false,
        mounts: absolutize_mounts(&project.base_dir, &spec.mounts)?,
    })
}

/// The image a VM clones: a plain base image, or — for a `build:` entry —
/// the recipe's `tag`, built on demand when it does not exist yet. The
/// recipe inherits the project's env source: the project entry point owns the
/// `.env` context (a standalone `vmcrate build` uses the recipe's own).
fn resolve_image(
    ctx: &Ctx,
    project: &Compose,
    env: &EnvSource,
    spec: &crate::compose::VmSpec,
) -> Result<String> {
    let service_cfg = service_config(ctx, project, spec);
    let backend = service_cfg.backend;
    match &spec.build {
        Some(b) => {
            let path = abs_path(&project.base_dir, b);
            let mut warnings = Vec::new();
            let mut recipe = crate::buildfile::load(Path::new(&path), env, &mut warnings)
                .with_context(|| format!("cannot load the build recipe {path}"))?;
            for w in &warnings {
                ui::warn(w);
            }
            let expected_os = project.effective_os(&service_cfg, spec)?;
            if let Some(recipe_os) = &recipe.os {
                if crate::platform::validate_guest_os(recipe_os)?.as_conf() != expected_os {
                    bail!(
                        "VM '{}': build recipe OS '{}' does not match service OS '{}'",
                        spec.name,
                        recipe_os,
                        expected_os
                    );
                }
            } else {
                recipe.os = Some(expected_os);
            }
            if crate::api::vm_exists(&service_cfg, &recipe.tag)? {
                ui::info(format!(
                    "project: image '{}' already exists — skipping build",
                    recipe.tag
                ));
            } else {
                crate::commands::build::build_recipe(ctx, &recipe, &recipe.tag, Some(backend))?;
            }
            Ok(recipe.tag)
        }
        None => project.effective_image(&service_cfg, spec),
    }
}

/// One failed step of the run: abort the whole project (default) or record
/// it and continue (--keep-going).
fn handle_failure(
    vm: &str,
    res: Result<i32>,
    keep_going: bool,
    failed: &mut Vec<String>,
) -> Result<()> {
    match res {
        Ok(0) => Ok(()),
        Ok(code) => {
            if keep_going {
                ui::warn(format!("compose: '{vm}' exited with code {code}"));
                failed.push(vm.to_string());
                Ok(())
            } else {
                bail!("compose: '{vm}' exited with code {code}");
            }
        }
        Err(e) => {
            if keep_going {
                ui::warn(format!("compose: '{vm}' failed: {e:#}"));
                failed.push(vm.to_string());
                Ok(())
            } else {
                Err(e)
            }
        }
    }
}

fn validate_local_image_backend(
    cfg: &crate::config::Config,
    state: &crate::state::State,
    image: &str,
    requested: crate::backends::BackendKind,
) -> Result<()> {
    if crate::security::check_vm_name(image).is_ok() && state.conf_file(image).is_file() {
        let actual = crate::api::vm_backend_kind(cfg, image)?;
        if actual != requested {
            bail!(
                "local image VM '{image}' belongs to backend '{}'; service requests '{}', and cross-backend cloning is unsupported",
                actual.as_conf(),
                requested.as_conf()
            );
        }
    }
    Ok(())
}

/// compose up: create the missing VMs level by level (deps first), start each
/// level in parallel (the IP waits overlap), then wire the per-VM extras:
/// keyinstall, secrets, provision steps.
fn up(
    ctx: &Ctx,
    compose: &Compose,
    env: &EnvSource,
    profiles: &[String],
    wanted: &[String],
    no_provision: bool,
    keep_going: bool,
) -> Result<i32> {
    let selected = compose.filter_profiles(compose.select(wanted)?, profiles);
    if selected.iter().any(|spec| !spec.mounts.is_empty()) {
        crate::security::require_host_mount_admission()?;
    }
    #[cfg(windows)]
    for spec in &selected {
        let name = compose.full_name(&ctx.cfg, spec);
        // Decide for the whole plan before pulling, cloning, or starting
        // earlier services. Never read a stored mount's untrusted contents.
        crate::security::require_no_unverified_stored_mounts(&ctx.state, &name)?;
    }
    let levels = compose.topo_levels(&selected)?;
    validate_links(compose, &selected, &ctx.cfg)?;
    // Validate the entire selected plan before the first pull, clone or start.
    // Backend capability mistakes should not leave a half-created project.
    for spec in &selected {
        let service_cfg = service_config(ctx, compose, spec);
        crate::api::backend_host_supported_for_kind(&ctx.cfg, service_cfg.backend)?;
        crate::api::require_backend(&service_cfg)?;
        let os = compose.effective_os(&service_cfg, spec)?;
        if os == "windows" {
            if keep_going {
                continue;
            }
            bail!(
                "VM '{}': Windows guests are not supported yet (Tart supports macOS/Linux guests; vetu supports Linux guests)",
                spec.name
            );
        }
        let guest = crate::platform::validate_guest_os(&os)?;
        crate::api::guest_supported_for_backend(&ctx.cfg, service_cfg.backend, guest)?;
        let mounts = absolutize_mounts(&compose.base_dir, &spec.mounts)?;
        let parsed = crate::mounts::parse_mount_specs(&mounts)?;
        crate::mounts::check_alias_collisions(&parsed)?;
        for mount in &parsed {
            crate::security::check_mount(&service_cfg, Path::new(&mount.host), &mount.flags)?;
        }
        let requested_mounts: Vec<_> = parsed
            .iter()
            .map(|m| crate::state::Mount {
                host: m.host.clone(),
                alias: m.alias.clone(),
                flags: m.flags.clone(),
            })
            .collect();
        crate::api::validate_features_for_backend(
            &ctx.cfg,
            service_cfg.backend,
            false,
            if spec.rosetta { "yes" } else { "no" },
            &requested_mounts,
        )?;
        if let Some(image) = &spec.image {
            validate_local_image_backend(&ctx.cfg, &ctx.state, image, service_cfg.backend)?;
        }
        if spec.auto_provision && !no_provision {
            for script in &spec.provision {
                let path = abs_path(&compose.base_dir, script);
                if !Path::new(&path).is_file() {
                    bail!(
                        "VM '{}': provision script does not exist: {path}",
                        spec.name
                    );
                }
            }
        }
        if let Some(path) = &spec.build {
            let path = abs_path(&compose.base_dir, path);
            let mut warnings = Vec::new();
            let recipe = crate::buildfile::load(Path::new(&path), env, &mut warnings)
                .with_context(|| format!("cannot load the build recipe {path}"))?;
            crate::security::check_vm_name(&recipe.tag)?;
            let recipe_guest = match recipe.os.as_deref() {
                Some(os) => crate::platform::validate_guest_os(os)?,
                None => guest,
            };
            if recipe_guest != guest {
                bail!(
                    "VM '{}': build recipe OS '{}' does not match service OS '{}'",
                    spec.name,
                    recipe_guest.as_conf(),
                    guest.as_conf()
                );
            }
            crate::api::guest_supported_for_backend(&ctx.cfg, service_cfg.backend, recipe_guest)?;
            validate_local_image_backend(&ctx.cfg, &ctx.state, &recipe.from, service_cfg.backend)?;
            if ctx.state.conf_file(&recipe.tag).is_file() {
                let tag_backend = crate::api::vm_backend_kind(&ctx.cfg, &recipe.tag)?;
                if tag_backend != service_cfg.backend {
                    bail!(
                        "build tag '{}' already belongs to backend '{}', but service '{}' requests '{}'",
                        recipe.tag,
                        tag_backend.as_conf(),
                        spec.name,
                        service_cfg.backend.as_conf()
                    );
                }
            }
        }
    }
    let mut failed: Vec<String> = Vec::new();

    for (li, level) in levels.iter().enumerate() {
        ui::info(format!(
            "compose: level {} — {}",
            li + 1,
            level
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));

        // create sequentially: tart clone is heavy I/O and tart has no locking
        for spec in level {
            let name = compose.full_name(&ctx.cfg, spec);
            let service_cfg = service_config(ctx, compose, spec);
            let os = compose.effective_os(&service_cfg, spec)?;
            if os == "windows" {
                let res = Err(anyhow!(
                    "VM '{name}': Windows guests are not supported yet (Tart supports macOS/Linux guests; vetu supports Linux guests)"
                ));
                handle_failure(&spec.name, res, keep_going, &mut failed)?;
                continue;
            }
            if crate::api::vm_exists(&service_cfg, &name)? {
                let actual = crate::api::vm_backend_kind(&service_cfg, &name)?;
                if actual != service_cfg.backend {
                    bail!(
                        "compose service '{}' exists on backend '{}' but requests '{}'",
                        name,
                        actual.as_conf(),
                        service_cfg.backend.as_conf()
                    );
                }
                ui::info(format!(
                    "compose: '{name}' already exists — skipping create"
                ));
                continue;
            }
            let image = resolve_image(ctx, compose, env, spec)?;
            let opts = create_opts(compose, ctx, spec, &os, &image)?;
            handle_failure(
                &spec.name,
                crate::commands::create::run(ctx, opts),
                keep_going,
                &mut failed,
            )?;
        }

        // start the level in parallel — every thread waits for its own IP
        let results = thread::scope(|s| -> Result<Vec<(String, Result<i32>)>> {
            let handles: Vec<_> = level
                .iter()
                .map(|spec| {
                    let name = compose.full_name(&ctx.cfg, spec);
                    s.spawn(move || {
                        if crate::api::vm_running(&ctx.cfg, &name) {
                            ui::info(format!("compose: '{name}' is already running"));
                            return (spec.name.clone(), Ok(0));
                        }
                        (
                            spec.name.clone(),
                            crate::commands::start::run_named(ctx, &name, false, true),
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .map_err(|_| anyhow!("compose up worker thread panicked"))
                })
                .collect::<Result<Vec<_>>>()
        })?;
        for (vm, res) in results {
            handle_failure(&vm, res, keep_going, &mut failed)?;
        }

        // per-VM extras for the level that just came up
        for spec in level {
            if failed.contains(&spec.name) {
                continue;
            }
            let name = compose.full_name(&ctx.cfg, spec);
            if let Err(e) = post_up(ctx, compose, spec, &name, no_provision) {
                handle_failure(&spec.name, Err(e), keep_going, &mut failed)?;
            }
        }
    }

    // wire the links: every linked guest gets a managed /etc/hosts block
    let active = Compose {
        prefix: compose.prefix.clone(),
        vms: selected.iter().map(|spec| (*spec).clone()).collect(),
        base_dir: compose.base_dir.clone(),
    };
    let map = crate::net::links_map(&active, &ctx.cfg, &ctx.state);
    if !map.is_empty() {
        let (synced, skipped) = crate::net::sync_all(&ctx.cfg, &ctx.state, &map)?;
        ui::info(format!(
            "compose: hosts sync — {synced} updated, {skipped} skipped"
        ));
    }

    crate::logging::audit(
        "compose_up",
        "compose",
        &format!(
            "{} vm(s), failed: {}",
            selected.len(),
            if failed.is_empty() {
                "none".to_string()
            } else {
                failed.join(",")
            }
        ),
    );
    if !failed.is_empty() {
        ui::warn(format!("compose: failed VMs: {}", failed.join(", ")));
        return Ok(1);
    }
    ui::info("compose: all VMs are up");
    Ok(0)
}

/// After a VM is up: install the SSH key if missing, push the declared
/// secrets, run the provision steps (only when auto_provision is set).
fn post_up(
    ctx: &Ctx,
    compose: &Compose,
    spec: &crate::compose::VmSpec,
    name: &str,
    no_provision: bool,
) -> Result<()> {
    let ip = crate::api::vm_ip(&ctx.cfg, name).unwrap_or_default();
    if !crate::commands::start::ssh_key_works(&ctx.state, name, &ip) {
        ui::info(format!("compose: installing the SSH key into {name}..."));
        crate::commands::remote::keyinstall_named(ctx, name)?;
    }
    for secret in &spec.secrets {
        if !ctx.state.secret_file(name, secret).is_file() {
            ui::warn(format!(
                "compose: secret '{secret}' is not stored on the host — skipped (vmcrate secret {name} set {secret})"
            ));
            continue;
        }
        crate::secrets::push(&ctx.cfg, &ctx.state, name, Some(secret))?;
    }
    if no_provision || spec.provision.is_empty() {
        return Ok(());
    }
    if !spec.auto_provision {
        ui::info(format!(
            "compose: '{name}' declares provision steps but auto_provision = false — run: vmcrate provision {name}"
        ));
        return Ok(());
    }
    let scripts: Vec<String> = spec
        .provision
        .iter()
        .map(|p| abs_path(&compose.base_dir, p))
        .collect();
    let n = crate::provision::run_steps(&ctx.cfg, &ctx.state, name, &scripts, false, None)?;
    ui::info(format!("compose: provisioned '{name}' ({n} step(s))"));
    Ok(())
}

/// Managed host-file links work only when every endpoint uses Tart's shared
/// NAT network. Validate both ends before creating any service.
fn validate_links(
    compose: &Compose,
    selected: &[&crate::compose::VmSpec],
    cfg: &crate::config::Config,
) -> Result<()> {
    use crate::backends::BackendKind;
    let selected_names: Vec<&str> = selected.iter().map(|s| s.name.as_str()).collect();
    for spec in selected.iter().copied().filter(|s| !s.links.is_empty()) {
        for peer_name in &spec.links {
            let peer = compose
                .vms
                .iter()
                .find(|s| s.name == *peer_name)
                .expect("validated link");
            let a = compose.effective_backend(cfg, spec);
            let b = compose.effective_backend(cfg, peer);
            if a != BackendKind::Tart || b != BackendKind::Tart {
                bail!(
                    "managed link '{} -> {}' requires both services to use Tart (got {} and {})",
                    spec.name,
                    peer.name,
                    a.as_conf(),
                    b.as_conf()
                );
            }
            if !selected_names.contains(&peer.name.as_str()) {
                bail!(
                    "managed link '{} -> {}' cannot be synchronized because the peer is excluded by profile or --vm selection",
                    spec.name,
                    peer.name
                );
            }
            crate::api::require_peer_network_for_backend(cfg, a)?;
        }
    }
    Ok(())
}

/// compose restart: stop+start every VM of the project (docker compose
/// restart). Stopped VMs are simply started.
fn restart_all(ctx: &Ctx, compose: &Compose) -> Result<i32> {
    for spec in &compose.vms {
        let name = compose.full_name(&ctx.cfg, spec);
        crate::commands::restart::run_named(ctx, &name)?;
    }
    Ok(0)
}

fn stop(ctx: &Ctx, compose: &Compose) -> Result<i32> {
    for spec in &compose.vms {
        let name = compose.full_name(&ctx.cfg, spec);
        crate::commands::lifecycle::stop_named(ctx, &name)?;
    }
    ui::info("compose: all VMs stopped");
    Ok(0)
}

/// compose down: stop + destroy every VM (metadata, sanitized copies and the
/// ssh-config entries go with them).
fn down(ctx: &Ctx, compose: &Compose) -> Result<i32> {
    for spec in &compose.vms {
        let name = compose.full_name(&ctx.cfg, spec);
        crate::commands::lifecycle::rm_named(ctx, &name, true)?;
    }
    ui::info("compose: project torn down");
    Ok(0)
}

fn exec(ctx: &Ctx, compose: &Compose, vm: &str, command: Vec<String>) -> Result<i32> {
    let spec = compose
        .vms
        .iter()
        .find(|s| s.name == vm)
        .ok_or_else(|| anyhow::anyhow!("VM '{vm}' is not in the compose file"))?;
    crate::commands::remote::exec_named(ctx, &compose.full_name(&ctx.cfg, spec), command)
}

fn logs(ctx: &Ctx, compose: &Compose, vm: &str) -> Result<i32> {
    let spec = compose
        .vms
        .iter()
        .find(|s| s.name == vm)
        .ok_or_else(|| anyhow::anyhow!("VM '{vm}' is not in the compose file"))?;
    let name = compose.full_name(&ctx.cfg, spec);
    crate::commands::logs::run_named(ctx, &name)
}

/// compose pull: every effective image, deduplicated.
fn pull(ctx: &Ctx, compose: &Compose, env: &EnvSource) -> Result<i32> {
    let mut images: Vec<(crate::backends::BackendKind, String)> = Vec::new();
    for spec in &compose.vms {
        let backend = compose.effective_backend(&ctx.cfg, spec);
        let mut service_cfg = ctx.cfg.clone();
        service_cfg.backend = backend;
        if spec.backend.is_some() && backend != ctx.cfg.backend {
            service_cfg.default_os = match backend {
                crate::backends::BackendKind::Vetu | crate::backends::BackendKind::Micro => "linux",
                _ => "macos",
            }
            .to_string();
        }
        let image = if let Some(path) = &spec.build {
            let recipe_path = abs_path(&compose.base_dir, path);
            let mut warnings = Vec::new();
            let from = crate::buildfile::load(Path::new(&recipe_path), env, &mut warnings)
                .with_context(|| format!("cannot load the build recipe {recipe_path}"))?
                .from;
            for warning in warnings {
                ui::warn(warning);
            }
            from
        } else {
            compose.effective_image(&service_cfg, spec)?
        };
        crate::api::backend_host_supported_for_kind(&ctx.cfg, backend)?;
        if !images.contains(&(backend, image.clone())) {
            images.push((backend, image));
        }
    }
    for (backend, image) in images {
        let mut service_cfg = ctx.cfg.clone();
        service_cfg.backend = backend;
        // an image already present locally needs no download (the same rule
        // create follows before cloning)
        if crate::api::vm_exists(&service_cfg, &image)? {
            ui::info(format!("{image} is already local — skipping"));
            continue;
        }
        ui::info(format!("pulling {image}..."));
        crate::api::pull_for_backend(&ctx.cfg, backend, &image)?;
    }
    Ok(0)
}

/// compose config: validate the file and print the effective plan.
fn config(ctx: &Ctx, compose: &Compose, env: &EnvSource) -> Result<i32> {
    for spec in &compose.vms {
        let name = compose.full_name(&ctx.cfg, spec);
        println!("vm {}:", name);
        let service_cfg = service_config(ctx, compose, spec);
        println!("  os: {}", compose.effective_os(&service_cfg, spec)?);
        println!(
            "  backend: {}",
            compose.effective_backend(&ctx.cfg, spec).as_conf()
        );
        if let Some(b) = &spec.build {
            let recipe_path = abs_path(&compose.base_dir, b);
            println!("  build: {recipe_path}");
            // the effective image of a built VM is the recipe's tag
            let mut warnings = Vec::new();
            match crate::buildfile::load(Path::new(&recipe_path), env, &mut warnings) {
                Ok(recipe) => println!("  image: {}", recipe.tag),
                Err(e) => println!("  build error: {e:#}"),
            }
            for w in warnings {
                ui::warn(w);
            }
        } else {
            println!("  image: {}", compose.effective_image(&service_cfg, spec)?);
        }
        if let Some(cpu) = &spec.cpu {
            println!("  cpu: {cpu}");
        }
        if let Some(mem) = &spec.memory_mb {
            println!("  memory_mb: {mem}");
        }
        if let Some(disk) = &spec.disk_gb {
            println!("  disk_gb: {disk}");
        }
        if !spec.mounts.is_empty() {
            println!("  mounts:");
            for m in absolutize_mounts(&compose.base_dir, &spec.mounts)? {
                println!("    - {m}");
            }
        }
        if !spec.secrets.is_empty() {
            println!("  secrets: {}", spec.secrets.join(", "));
        }
        if !spec.provision.is_empty() {
            println!("  provision:");
            for p in &spec.provision {
                println!("    - {}", abs_path(&compose.base_dir, p));
            }
        }
        if !spec.links.is_empty() {
            println!("  links: {}", spec.links.join(", "));
        }
        if !spec.depends_on.is_empty() {
            println!("  depends_on: {}", spec.depends_on.join(", "));
        }
        if !spec.profiles.is_empty() {
            println!("  profiles: {}", spec.profiles.join(", "));
        }
        println!("  auto_provision: {}", spec.auto_provision);
    }
    Ok(0)
}

/// Guest-to-guest networking: hosts blocks from the compose links.
fn net(ctx: &Ctx, compose: &Compose, action: NetAction) -> Result<i32> {
    let map = crate::net::links_map(compose, &ctx.cfg, &ctx.state);
    if map.values().any(|peers| !peers.is_empty()) {
        let selected: Vec<_> = compose.vms.iter().collect();
        validate_links(compose, &selected, &ctx.cfg)?;
    }
    match action {
        NetAction::Status => crate::net::status(&ctx.cfg, &ctx.state, &map),
        NetAction::Sync => {
            let (synced, skipped) = crate::net::sync_all(&ctx.cfg, &ctx.state, &map)?;
            ui::info(format!("compose net: {synced} synced, {skipped} skipped"));
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abs_path_keeps_absolute_and_joins_relative() {
        #[cfg(windows)]
        let (base, absolute, joined) = (r"C:\base", r"D:\etc\x", r"C:\base\rel");
        #[cfg(not(windows))]
        let (base, absolute, joined) = ("/base", "/etc/x", "/base/rel");

        assert!(Path::new(absolute).is_absolute());
        assert_eq!(abs_path(Path::new(base), absolute), absolute);
        assert_eq!(abs_path(Path::new(base), "rel"), joined);
    }

    #[test]
    fn relative_mounts_resolve_against_the_compose_dir() {
        // never std::env::temp_dir(): macOS canonicalizes it into a system zone
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = crate::testutil::TempDir::new(&Path::new(&base).join("Dev"), "vmcrate-abs");
        let proj = dir.path().join("project");
        std::fs::create_dir_all(&proj).unwrap();
        let specs = vec![
            "project:work".to_string(),              // relative host
            format!("{}:abs", dir.path().display()), // absolute host
            "docs:docs:ro".to_string(),              // flags survive the rewrite
        ];
        let out = absolutize_mounts(dir.path(), &specs).unwrap();
        assert_eq!(
            out,
            vec![
                format!("{}:work", proj.display()),
                format!("{}:abs", dir.path().display()),
                format!("{}:docs:ro", dir.path().join("docs").display()),
            ]
        );
        // more than one ':' is still a syntax error
        assert!(absolutize_mounts(dir.path(), &["a:b:c:d".to_string()]).is_err());
    }
}
