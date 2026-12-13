//! `build` — materialize a Sandboxfile into a reusable stopped VM image.
//!
//! The recipe's `tag` becomes a local VM that other VMs clone (tart has no
//! separate image store); compose files reference it via `build:` and get it
//! built on demand.

use crate::buildfile::{Recipe, Step};
use crate::ctx::Ctx;
use crate::ui;
use anyhow::{Context as _, Result, anyhow, bail};
use std::fs;
use std::path::{Path, PathBuf};

/// Build a reusable VM image from a recipe file.
pub fn run(
    ctx: &Ctx,
    file: Option<&str>,
    tag: Option<&str>,
    env_file: Option<&str>,
) -> Result<i32> {
    let path = match file {
        Some(f) => PathBuf::from(f),
        None => crate::buildfile::DEFAULT_FILES
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .ok_or_else(|| {
                anyhow!(
                    "no recipe here — expected {} or {} (or pass -f)",
                    crate::buildfile::DEFAULT_FILES[0],
                    crate::buildfile::DEFAULT_FILES[1]
                )
            })?,
    };
    // The recipe's own .env provides the interpolation values (from/tag/os);
    // an explicit --env-file must exist, the default one is optional.
    let mut warnings = Vec::new();
    let env = crate::envfile::load_env_source(&path, env_file.map(Path::new), &mut warnings)?;
    let recipe = crate::buildfile::load(&path, &env, &mut warnings)?;
    for w in &warnings {
        ui::warn(w);
    }
    let tag = tag.unwrap_or(&recipe.tag).to_string();
    build_recipe(ctx, &recipe, &tag, None)?;
    ui::info(format!(
        "built image '{tag}' — reference it in a compose file as image: {tag}"
    ));
    Ok(0)
}

/// Build the image: clone the base, boot, keyinstall, run the ordered steps,
/// stop. Shared with the compose layer (a `build:` entry builds on demand).
pub fn build_recipe(
    ctx: &Ctx,
    recipe: &Recipe,
    tag: &str,
    backend: Option<crate::backends::BackendKind>,
) -> Result<()> {
    // the tag becomes a VM name during the build — the same traversal and
    // injection surface as `create` (the recipe may come from any Sandboxfile)
    crate::security::check_vm_name(tag)?;
    let mut selected_cfg = ctx.cfg.clone();
    if let Some(kind) = backend {
        selected_cfg.backend = kind;
    }
    if crate::api::vm_exists(&selected_cfg, tag)? {
        bail!("image '{tag}' already exists — remove it first: vmcrate rm {tag} -f");
    }
    ui::info(format!(
        "building image '{tag}' from {} ({} step(s))...",
        recipe.from,
        recipe.steps.len()
    ));
    // 1. clone the base — create also pulls a missing OCI image and writes
    //    the .conf (pull happens before anything else, fail fast)
    let opts = crate::commands::create::CreateOpts {
        name: Some(tag.to_string()),
        backend,
        sandbox: None,
        exact_name: true,
        image: Some(recipe.from.clone()),
        os: recipe.os.clone(),
        user: None,
        pass: None,
        cpu: None,
        memory: None,
        disk: None,
        rosetta: false,
        gui: false,
        mounts: vec![],
    };
    crate::commands::create::run(ctx, opts)?;
    // 2. boot + key so the steps can run inside
    crate::commands::start::run_named(ctx, tag, false, true)?;
    crate::commands::remote::keyinstall_named(ctx, tag)?;
    // 3. ordered steps: script files as-is, inline commands materialized into
    //    temp scripts (a fresh clone has no provision markers — all steps run)
    fs::create_dir_all(ctx.state.tmp_dir())?;
    let mut scripts: Vec<String> = Vec::new();
    for (i, step) in recipe.steps.iter().enumerate() {
        let path = match step {
            Step::File(p) => p.clone(),
            Step::Inline(cmd) => {
                let f = ctx.state.tmp_dir().join(format!("build-{:02}.sh", i + 1));
                fs::write(&f, format!("{cmd}\n"))
                    .with_context(|| format!("cannot write {}", f.display()))?;
                f
            }
        };
        scripts.push(path.to_string_lossy().to_string());
    }
    crate::provision::run_steps(&ctx.cfg, &ctx.state, tag, &scripts, false, None)?;
    // 4. stop — a stopped VM is the image
    crate::commands::lifecycle::stop_named(ctx, tag)?;
    Ok(())
}
