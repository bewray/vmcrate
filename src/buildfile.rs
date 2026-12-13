//! Sandboxfile: the build recipe for a reusable VM image — the Dockerfile
//! analogue of the toolchain.
//!
//! `from` names the base image, `tag` names the built image (a stopped local
//! VM that other VMs clone — tart has no separate image store), `run` lists
//! ordered build steps executed inside the guest. A step is a path to a
//! script file (relative to the recipe) when such a file exists there,
//! otherwise an inline shell command — the same ordering semantics as a
//! Dockerfile's RUN lines.

use crate::envfile::{EnvSource, opt_field};
use anyhow::{Result, anyhow, bail};
use std::fs;
use std::path::{Path, PathBuf};
use yaml_rust2::YamlLoader;

/// Default recipe file names, in discovery order.
pub const DEFAULT_FILES: &[&str] = &["Sandboxfile.yaml", "Sandboxfile.yml"];

/// One ordered build step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A script file on the host, run inside the guest.
    File(PathBuf),
    /// An inline shell command.
    Inline(String),
}

/// A parsed Sandboxfile recipe.
#[derive(Debug, Clone)]
pub struct Recipe {
    /// The base image to clone.
    pub from: String,
    /// The built image tag (a local VM name).
    pub tag: String,
    /// Optional guest OS hint (validated by create).
    pub os: Option<String>,
    /// Ordered build steps (script paths already resolved against the recipe).
    pub steps: Vec<Step>,
}

/// Load and parse a Sandboxfile recipe (YAML, like the compose file). The
/// host-side fields (`from`, `tag`, `os`) are interpolated from the shell
/// environment and the `.env` file; `run` steps stay verbatim — they execute
/// inside the guest, where the guest shell owns `$` expansion (interpolating
/// them here would corrupt `$HOME`-style references in existing recipes).
pub fn load(path: &Path, env: &EnvSource, warnings: &mut Vec<String>) -> Result<Recipe> {
    let src = fs::read_to_string(path)
        .map_err(|e| anyhow!("cannot read the recipe {}: {e}", path.display()))?;
    let docs = YamlLoader::load_from_str(&src)
        .map_err(|e| anyhow!("invalid YAML in {}: {e}", path.display()))?;
    let doc = docs
        .first()
        .ok_or_else(|| anyhow!("empty recipe: {}", path.display()))?;
    let base_dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    let mut interpolate_field = |what: &str, raw: Option<&str>| -> Result<Option<String>> {
        opt_field(what, raw, env, warnings).map_err(|e| anyhow!("{}: {e}", path.display()))
    };
    let from = interpolate_field("from", doc["from"].as_str())?
        .ok_or_else(|| anyhow!("the recipe needs `from:` (the base image)"))?;
    let tag = interpolate_field("tag", doc["tag"].as_str())?
        .ok_or_else(|| anyhow!("the recipe needs `tag:` (the built image name)"))?;
    let os = interpolate_field("os", doc["os"].as_str())?;
    let mut steps = Vec::new();
    for (i, item) in doc["run"]
        .as_vec()
        .map(|v| v.to_vec())
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        let raw = item
            .as_str()
            .ok_or_else(|| anyhow!("run step #{i} is not a string"))?
            .to_string();
        if raw.trim().is_empty() {
            bail!("{}: run step #{i}: an empty step", path.display());
        }
        let as_file = base_dir.join(&raw);
        // a step that names an existing file is a script; anything else is a
        // shell command (the Dockerfile-RUN reading of the list)
        if as_file.is_file() {
            steps.push(Step::File(as_file));
        } else {
            steps.push(Step::Inline(raw));
        }
    }
    Ok(Recipe {
        from,
        tag,
        os,
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envfile::EnvSource;

    fn write_recipe(tag: &str, content: &str) -> crate::testutil::TempDir {
        // never std::env::temp_dir(): macOS canonicalizes it into a system zone
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = crate::testutil::TempDir::new(
            &Path::new(&base).join("Dev"),
            &format!("vmcrate-recipe-{tag}"),
        );
        fs::write(dir.join("Sandboxfile.yaml"), content).unwrap();
        dir
    }

    #[test]
    fn recipe_parses_from_tag_and_mixed_steps() {
        let dir = write_recipe(
            "mixed",
            "from: ghcr.io/cirruslabs/ubuntu:latest\ntag: proj-base\nos: linux\nrun:\n  - scripts/01-apt.sh\n  - apt-get install -y curl\n",
        );
        fs::create_dir_all(dir.join("scripts")).unwrap();
        fs::write(dir.join("scripts/01-apt.sh"), "apt update\n").unwrap();
        let r = load_recipe(&dir);
        assert_eq!(r.from, "ghcr.io/cirruslabs/ubuntu:latest");
        assert_eq!(r.tag, "proj-base");
        assert_eq!(r.os.as_deref(), Some("linux"));
        assert_eq!(r.steps.len(), 2);
        assert!(matches!(&r.steps[0], Step::File(p) if p.ends_with("scripts/01-apt.sh")));
        assert_eq!(r.steps[1], Step::Inline("apt-get install -y curl".into()));
    }

    #[test]
    fn missing_required_fields_are_rejected() {
        let dir = write_recipe("nofrom", "tag: x\n");
        assert!(try_load(&dir).is_err());
        let dir = write_recipe("notag", "from: img\n");
        assert!(try_load(&dir).is_err());
        let dir = write_recipe("empty", "");
        assert!(try_load(&dir).is_err());
    }

    #[test]
    fn empty_inline_step_is_rejected() {
        let dir = write_recipe("blank", "from: i\ntag: t\nrun:\n  - \"   \"\n");
        assert!(try_load(&dir).is_err());
    }
    fn try_load(dir: &crate::testutil::TempDir) -> Result<Recipe> {
        let env = EnvSource::default();
        let mut warnings = Vec::new();
        load(&dir.join("Sandboxfile.yaml"), &env, &mut warnings)
    }

    fn load_recipe(dir: &crate::testutil::TempDir) -> Recipe {
        try_load(dir).unwrap()
    }

    #[test]
    fn env_interpolates_from_tag_os_but_never_run_steps() {
        let dir = write_recipe(
            "envinterp",
            "from: ${BASE}
tag: ${TAG}
os: ${OSV:-linux}
run:
  - echo $HOME/bin
  - ${BASE}/install.sh
",
        );
        let env = EnvSource::from_vars(
            [("BASE", "ghcr.io/x/y:1"), ("TAG", "built-img")]
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        let mut warnings = Vec::new();
        let r = load(&dir.join("Sandboxfile.yaml"), &env, &mut warnings).unwrap();
        assert_eq!(r.from, "ghcr.io/x/y:1");
        assert_eq!(r.tag, "built-img");
        assert_eq!(r.os.as_deref(), Some("linux"));
        // run steps are guest-side shell text: `$HOME` must survive verbatim
        assert_eq!(r.steps[0], Step::Inline("echo $HOME/bin".into()));
        // host-side-looking paths inside run are still guest text
        assert_eq!(r.steps[1], Step::Inline("${BASE}/install.sh".into()));
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn env_required_from_names_the_recipe() {
        let dir = write_recipe("envreq", "tag: t\nfrom: ${BASE:?set BASE}\n");
        let e = try_load(&dir).unwrap_err().to_string();
        assert!(e.contains("from") && e.contains("BASE"), "{e}");
    }
}
