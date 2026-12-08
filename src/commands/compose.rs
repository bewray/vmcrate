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
        ComposeAction::Pull => pull(ctx, &compose),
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
fn load_project(
    path: &Path,
    env_file: Option<&str>,
) -> Result<(Compose, crate::envfile::EnvSource, Vec<String>)> {
    if !path.is_file() {
        bail!(
            "no compose file at {} — create one (see ROADMAP 4.1) or pass -f",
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
        exact_name: true,
        image: Some(image.to_string()),
        os: Some(os.to_string()),
        user: None,
        pass: None,
        cpu: spec.cpu.clone(),
        memory: spec.memory_mb.clone(),
        disk: spec.disk_gb.clone(),
        rosetta: spec.rosetta,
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
    match &spec.build {
        Some(b) => {
            let path = abs_path(&project.base_dir, b);
            let mut warnings = Vec::new();
            let recipe = crate::buildfile::load(Path::new(&path), env, &mut warnings)
                .with_context(|| format!("cannot load the build recipe {path}"))?;
            for w in &warnings {
                ui::warn(w);
            }
            if crate::api::vm_exists(&ctx.cfg, &recipe.tag)? {
                ui::info(format!(
                    "project: image '{}' already exists — skipping build",
                    recipe.tag
                ));
            } else {
                crate::commands::build::build_recipe(ctx, &recipe, &recipe.tag)?;
            }
            Ok(recipe.tag)
        }
        None => project.effective_image(&ctx.cfg, spec),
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
    let levels = compose.topo_levels(&selected)?;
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
            let os = compose.effective_os(&ctx.cfg, spec)?;
            if os == "windows" {
                let res = Err(anyhow!(
                    "VM '{name}': windows guests are not supported yet (tart runs macOS and Linux guests)"
                ));
                handle_failure(&spec.name, res, keep_going, &mut failed)?;
                continue;
            }
            if crate::api::vm_exists(&ctx.cfg, &name)? {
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
        let results = thread::scope(|s| {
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
                            crate::commands::start::run_named(ctx, &name, false),
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("compose up thread panicked"))
                .collect::<Vec<(String, Result<i32>)>>()
        });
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
    let map = crate::net::links_map(compose, &ctx.cfg, &ctx.state);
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
                "compose: secret '{secret}' is not stored on the host — skipped (vmcrate secret set {name} {secret})"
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
fn pull(ctx: &Ctx, compose: &Compose) -> Result<i32> {
    let mut images: Vec<String> = Vec::new();
    for spec in &compose.vms {
        let image = compose.effective_image(&ctx.cfg, spec)?;
        if !images.contains(&image) {
            images.push(image);
        }
    }
    for image in images {
        // an image already present locally needs no download (the same rule
        // create follows before cloning)
        if crate::api::vm_exists(&ctx.cfg, &image)? {
            ui::info(format!("{image} is already local — skipping"));
            continue;
        }
        ui::info(format!("pulling {image}..."));
        crate::api::pull(&ctx.cfg, &image)?;
    }
    Ok(0)
}

/// compose config: validate the file and print the effective plan.
fn config(ctx: &Ctx, compose: &Compose, env: &EnvSource) -> Result<i32> {
    for spec in &compose.vms {
        let name = compose.full_name(&ctx.cfg, spec);
        println!("vm {}:", name);
        println!("  os: {}", compose.effective_os(&ctx.cfg, spec)?);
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
            println!("  image: {}", compose.effective_image(&ctx.cfg, spec)?);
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
        assert_eq!(abs_path(Path::new("/base"), "/etc/x"), "/etc/x");
        assert_eq!(abs_path(Path::new("/base"), "rel"), "/base/rel");
    }

    #[test]
    fn relative_mounts_resolve_against_the_compose_dir() {
        // never std::env::temp_dir(): macOS canonicalizes it into a system zone
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir =
            crate::testutil::TempDir::new(&std::path::Path::new(&base).join("Dev"), "vmcrate-abs");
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
