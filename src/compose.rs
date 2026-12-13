//! Compose: the declarative multi-VM project file (`vmcrate-compose.yaml`).
//!
//! YAML on purpose: a project-level multi-VM description follows the
//! docker-compose convention teams already know, while the global vmcrate
//! config stays TOML. This module owns parsing, validation and
//! planning: which VMs exist, which image/OS each one gets, and the order
//! they must come up in (`depends_on`, Kahn topological levels). Executing
//! the plan stays in the command adapter — it reuses the same
//! create/up/secrets/provision primitives a single VM uses, so compose never
//! grows a second way to start a VM. Host-side values support `${VAR}`
//! interpolation from the shell environment and a project `.env` (the
//! mechanics live in `envfile`).

use crate::config::Config;
use crate::envfile::{EnvSource, list_field, opt_field};
use anyhow::{Result, anyhow, bail};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use yaml_rust2::{Yaml, YamlLoader};

/// One `vm:` entry, verbatim from the file (defaults applied later).
#[derive(Debug, Clone, Default)]
pub struct VmSpec {
    pub name: String,
    /// Hypervisor selected for this service; absent uses the process default.
    pub backend: Option<crate::backends::BackendKind>,
    pub os: Option<String>,
    pub image: Option<String>,
    pub cpu: Option<String>,
    pub memory_mb: Option<String>,
    pub disk_gb: Option<String>,
    pub rosetta: bool,
    pub mounts: Vec<String>,
    pub secrets: Vec<String>,
    pub provision: Vec<String>,
    pub links: Vec<String>,
    pub depends_on: Vec<String>,
    pub profiles: Vec<String>,
    pub auto_provision: bool,
    /// Build recipe (Sandboxfile) — the VM is cloned from the built image
    /// instead of a plain base image.
    pub build: Option<String>,
}

/// A parsed compose project.
#[derive(Debug, Clone)]
pub struct Compose {
    /// VM name prefix for the whole project (falls back to the global config).
    pub prefix: Option<String>,
    pub vms: Vec<VmSpec>,
    /// The compose file directory — relative mount/provision paths resolve
    /// from here, like docker-compose.
    pub base_dir: PathBuf,
}

/// A scalar as a string, whatever way YAML typed it (`cpu: 8` → "8").
fn scalar_string(v: &Yaml) -> Option<String> {
    match v {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Real(r) => Some(r.clone()),
        _ => None,
    }
}

impl Compose {
    /// Load and parse `vmcrate-compose.yaml` (or an explicit -f path). Every
    /// field of the file is host-side configuration, so all of it goes
    /// through `${VAR}` interpolation (shell env and `.env` values) before
    /// validation — warnings are collected for the caller to print.
    pub fn load(path: &Path, env: &EnvSource, warnings: &mut Vec<String>) -> Result<Compose> {
        let src = fs::read_to_string(path)
            .with_context(|| format!("cannot read the compose file {}", path.display()))?;
        let docs = YamlLoader::load_from_str(&src)
            .map_err(|e| anyhow!("invalid YAML in {}: {e}", path.display()))?;
        let doc = docs
            .first()
            .ok_or_else(|| anyhow!("empty compose file: {}", path.display()))?;
        let base_dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let prefix = opt_field(
            "settings.prefix",
            doc["settings"]["prefix"].as_str(),
            env,
            warnings,
        )?;
        let list = doc["vm"]
            .as_vec()
            .ok_or_else(|| anyhow!("the compose file needs a top-level `vm:` list"))?;
        let mut vms = Vec::new();
        for (i, item) in list.iter().enumerate() {
            let name = opt_field(
                &format!("vm #{i}: name"),
                item["name"].as_str(),
                env,
                warnings,
            )?
            .ok_or_else(|| anyhow!("vm #{i} has no name"))?;
            let field_label = |f: &str| format!("{name}: {f}");
            let os = opt_field(&field_label("os"), item["os"].as_str(), env, warnings)?;
            let backend_raw = opt_field(
                &field_label("backend"),
                item["backend"].as_str(),
                env,
                warnings,
            )?;
            let backend = match backend_raw.as_deref() {
                Some(raw) => {
                    // a backend removed with the microVM runtime (R0.4c)
                    // fails closed with the specific removal message
                    if let Some(message) = crate::backends::BackendKind::removed_backend_error(raw)
                    {
                        return Err(anyhow!("VM '{name}': {message}"));
                    }
                    Some(crate::backends::BackendKind::parse(raw).ok_or_else(|| {
                        anyhow!("VM '{name}': unknown backend '{raw}' (expected tart, vetu, hyperv, or micro; avf and qemu are reserved)")
                    })?)
                }
                None => None,
            };
            let image = opt_field(&field_label("image"), item["image"].as_str(), env, warnings)?;
            let cpu = opt_field(
                &field_label("cpu"),
                scalar_string(&item["cpu"]),
                env,
                warnings,
            )?;
            let memory_mb = opt_field(
                &field_label("memory_mb"),
                scalar_string(&item["memory_mb"]),
                env,
                warnings,
            )?;
            let disk_gb = opt_field(
                &field_label("disk_gb"),
                scalar_string(&item["disk_gb"]),
                env,
                warnings,
            )?;
            let mounts = list_field(
                &field_label("mounts"),
                &string_items(item, "mounts"),
                env,
                warnings,
            )?;
            let secrets = list_field(
                &field_label("secrets"),
                &string_items(item, "secrets"),
                env,
                warnings,
            )?;
            let provision = list_field(
                &field_label("provision"),
                &string_items(item, "provision"),
                env,
                warnings,
            )?;
            let links = list_field(
                &field_label("links"),
                &string_items(item, "links"),
                env,
                warnings,
            )?;
            let depends_on = list_field(
                &field_label("depends_on"),
                &string_items(item, "depends_on"),
                env,
                warnings,
            )?;
            let profiles = list_field(
                &field_label("profiles"),
                &string_items(item, "profiles"),
                env,
                warnings,
            )?;
            let build = opt_field(&field_label("build"), item["build"].as_str(), env, warnings)?;
            vms.push(VmSpec {
                name,
                backend,
                os,
                image,
                cpu,
                memory_mb,
                disk_gb,
                rosetta: item["rosetta"].as_bool().unwrap_or(false),
                mounts,
                secrets,
                provision,
                links,
                depends_on,
                profiles,
                auto_provision: item["auto_provision"].as_bool().unwrap_or(false),
                build,
            });
        }
        if vms.is_empty() {
            bail!("the compose file declares no VMs");
        }
        let compose = Compose {
            prefix,
            vms,
            base_dir,
        };
        compose.validate()?;
        Ok(compose)
    }
}

/// The string items of a YAML list field. Non-string entries are ignored,
/// like before interpolation existed — their shape is the consumer's problem.
fn string_items<'a>(item: &'a Yaml, key: &str) -> Vec<&'a str> {
    item[key]
        .as_vec()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default()
}

use anyhow::Context as _;

impl Compose {
    /// The full tart VM name for a spec (project prefix or the global one).
    pub fn full_name(&self, cfg: &Config, spec: &VmSpec) -> String {
        let prefix = self
            .prefix
            .clone()
            .unwrap_or_else(|| cfg.vm_name_prefix.clone());
        crate::config::normalize_name(&prefix, &spec.name)
    }

    /// The effective guest OS: the spec value or the global default. Windows
    /// parses as reserved here — refusing it is `up`'s job, so `compose
    /// config` can still render a plan that another host may execute.
    pub fn effective_os(&self, cfg: &Config, spec: &VmSpec) -> Result<String> {
        let raw = spec.os.clone().unwrap_or_else(|| cfg.default_os.clone());
        let guest = crate::platform::GuestOs::parse(&raw)
            .ok_or_else(|| anyhow!("VM '{}': unknown guest OS '{raw}'", spec.name))?;
        Ok(guest.as_conf().to_string())
    }

    pub fn effective_backend(&self, cfg: &Config, spec: &VmSpec) -> crate::backends::BackendKind {
        spec.backend.unwrap_or(cfg.backend)
    }

    /// The effective image: the spec value or the per-OS default (the same
    /// rule `create` follows — a Linux VM never gets a macOS image by accident).
    pub fn effective_image(&self, cfg: &Config, spec: &VmSpec) -> Result<String> {
        let guest = crate::platform::GuestOs::parse(&self.effective_os(cfg, spec)?)
            .unwrap_or(crate::platform::GuestOs::Macos);
        Ok(spec
            .image
            .clone()
            .unwrap_or_else(|| cfg.image_for(guest).to_string()))
    }

    /// Sanity checks: unique names, known references, parseable OS values.
    pub fn validate(&self) -> Result<()> {
        if let Some(prefix) = &self.prefix {
            validate_prefix(prefix)?;
        }
        let mut seen = BTreeMap::new();
        for spec in &self.vms {
            if spec.name.is_empty() {
                bail!("a `vm:` entry has an empty name");
            }
            // compose names come from a file — the same whitelist as the CLI
            crate::security::check_vm_name(&spec.name)?;
            if seen.insert(spec.name.clone(), true).is_some() {
                bail!("duplicate VM name '{}'", spec.name);
            }
            if let Some(os) = &spec.os
                && crate::platform::GuestOs::parse(os).is_none()
            {
                bail!("VM '{}': unknown guest OS '{os}'", spec.name);
            }
            if spec.image.is_some() && spec.build.is_some() {
                bail!(
                    "VM '{}': specify either image or build, not both",
                    spec.name
                );
            }
        }
        for spec in &self.vms {
            for dep in spec.depends_on.iter().chain(spec.links.iter()) {
                if !seen.contains_key(dep) {
                    bail!("VM '{}' references unknown VM '{dep}'", spec.name);
                }
            }
        }
        Ok(())
    }

    /// Keep only the requested VMs plus everything they (transitively) depend on.
    pub fn select(&self, wanted: &[String]) -> Result<Vec<&VmSpec>> {
        if wanted.is_empty() {
            return Ok(self.vms.iter().collect());
        }
        let mut keep: Vec<&VmSpec> = Vec::new();
        let mut queue: Vec<String> = wanted.to_vec();
        while let Some(n) = queue.pop() {
            let spec = self
                .vms
                .iter()
                .find(|s| s.name == n)
                .ok_or_else(|| anyhow!("unknown VM '{n}' in --vm"))?;
            if keep.iter().any(|s| s.name == n) {
                continue;
            }
            keep.push(spec);
            queue.extend(spec.depends_on.iter().cloned());
        }
        Ok(keep)
    }

    /// Filter by profiles: a VM without profiles always runs; a VM with
    /// profiles runs only when one of them was requested.
    pub fn filter_profiles<'a>(
        &self,
        vms: Vec<&'a VmSpec>,
        profiles: &[String],
    ) -> Vec<&'a VmSpec> {
        vms.into_iter()
            .filter(|s| s.profiles.is_empty() || s.profiles.iter().any(|p| profiles.contains(p)))
            .collect()
    }

    /// Kahn topological levels: level 0 has no (selected) dependencies, every
    /// later level depends only on earlier ones. compose up starts a level
    /// only after the previous level is up.
    pub fn topo_levels<'a>(&self, vms: &[&'a VmSpec]) -> Result<Vec<Vec<&'a VmSpec>>> {
        let selected: Vec<&str> = vms.iter().map(|s| s.name.as_str()).collect();
        let mut remaining: Vec<&VmSpec> = vms.to_vec();
        let mut done: Vec<String> = Vec::new();
        let mut levels = Vec::new();
        while !remaining.is_empty() {
            let level: Vec<&VmSpec> = remaining
                .iter()
                .filter(|s| {
                    s.depends_on
                        .iter()
                        .all(|d| !selected.contains(&d.as_str()) || done.contains(d))
                })
                .copied()
                .collect();
            if level.is_empty() {
                bail!("circular depends_on in the compose file");
            }
            for s in &level {
                done.push(s.name.clone());
            }
            remaining.retain(|s| !done.contains(&s.name));
            levels.push(level);
        }
        Ok(levels)
    }
}

fn validate_prefix(prefix: &str) -> Result<()> {
    if prefix.is_empty() {
        return Ok(());
    }
    let unsafe_char = prefix
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '/' | '\\'));
    if unsafe_char || prefix.contains("..") || prefix.starts_with(['.', '-']) {
        bail!(
            "settings.prefix '{prefix}' is unsafe: use letters, digits, '_', '-', '.' (no '/', '..', spaces or quotes)"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"
settings:
  prefix: myproj-

vm:
  - name: mac
    os: macos
    provision: [bootstrap/01.sh]
    links: [lin]
    auto_provision: true
  - name: lin
    os: linux
    depends_on: [mac]
    profiles: [full]
"#;

    fn write_compose(tag: &str, content: &str) -> crate::testutil::TempDir {
        // never std::env::temp_dir(): macOS canonicalizes it into a system zone
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = crate::testutil::TempDir::new(
            &Path::new(&base).join("Dev"),
            &format!("vmcrate-compose-{tag}"),
        );
        fs::write(dir.join("vmcrate-compose.yaml"), content).unwrap();
        dir
    }

    #[test]
    fn load_parses_prefix_and_specs() {
        let dir = write_compose("parse", FILE);
        let c = load_compose(&dir);
        assert_eq!(c.prefix.as_deref(), Some("myproj-"));
        assert_eq!(c.vms.len(), 2);
        assert!(c.vms[0].auto_provision);
        assert_eq!(c.vms[0].links, vec!["lin"]);
        assert_eq!(c.vms[1].depends_on, vec!["mac"]);
        assert_eq!(c.vms[1].profiles, vec!["full"]);
    }

    #[test]
    fn backend_parses_canonical_name_and_rejects_unknown_names() {
        let dir = write_compose("backend", "vm:\n  - name: a\n    backend: vetu\n");
        assert_eq!(
            load_compose(&dir).vms[0].backend,
            Some(crate::backends::BackendKind::Vetu)
        );
        let dir = write_compose("backendbad", "vm:\n  - name: a\n    backend: unknown\n");
        let error = try_load(&dir).unwrap_err().to_string();
        assert!(error.contains("unknown backend 'unknown'"), "{error}");
    }

    #[test]
    fn numeric_and_string_scalars_arrive_as_strings() {
        // cpu: 8 must work like cpu: "8" — create wants a plain string;
        // floats and quoted strings go through the same path
        let dir = write_compose(
            "scalars",
            "vm:\n  - name: a\n    cpu: \"8\"\n    memory_mb: 4096\n    disk_gb: 80.5\n",
        );
        let c = load_compose(&dir);
        assert_eq!(c.vms[0].cpu.as_deref(), Some("8"));
        assert_eq!(c.vms[0].memory_mb.as_deref(), Some("4096"));
        assert_eq!(c.vms[0].disk_gb.as_deref(), Some("80.5"));
    }

    #[test]
    fn topo_respects_dependencies_and_profiles() {
        let dir = write_compose("topo", FILE);
        let c = load_compose(&dir);
        let all = c.filter_profiles(c.vms.iter().collect(), &[]);
        assert_eq!(all.len(), 1, "the profiled VM is skipped without --profile");
        let all = c.filter_profiles(c.vms.iter().collect(), &["full".to_string()]);
        assert_eq!(all.len(), 2);
        let levels = c.topo_levels(&all).unwrap();
        assert_eq!(levels.len(), 2);
        assert_eq!(levels[0][0].name, "mac");
        assert_eq!(levels[1][0].name, "lin");
    }

    #[test]
    fn unknown_references_and_duplicates_are_rejected() {
        let dir = write_compose("bad", "vm:\n  - name: a\n    depends_on: [ghost]\n");
        assert!(try_load(&dir).is_err());
        let dir = write_compose("dup", "vm:\n  - name: a\n  - name: a\n");
        assert!(try_load(&dir).is_err());
        let dir = write_compose("bados", "vm:\n  - name: a\n    os: beos\n");
        assert!(try_load(&dir).is_err());
        let dir = write_compose(
            "cycle",
            "vm:\n  - name: a\n    depends_on: [b]\n  - name: b\n    depends_on: [a]\n",
        );
        let c = load_compose(&dir);
        let vms: Vec<&VmSpec> = c.vms.iter().collect();
        assert!(c.topo_levels(&vms).is_err());
    }

    #[test]
    fn select_pulls_transitive_dependencies() {
        let dir = write_compose(
            "select",
            "vm:\n  - name: a\n  - name: b\n    depends_on: [a]\n  - name: c\n",
        );
        let c = load_compose(&dir);
        let picked = c.select(&["b".to_string()]).unwrap();
        assert_eq!(picked.len(), 2);
        assert!(picked.iter().any(|s| s.name == "a"));
        assert!(picked.iter().any(|s| s.name == "b"));
    }
    /// The no-`.env` loader used by most tests (interpolation still reads
    /// the process environment, so test variables use obscure names).
    fn load_compose(dir: &crate::testutil::TempDir) -> Compose {
        try_load(dir).unwrap()
    }

    fn try_load(dir: &crate::testutil::TempDir) -> Result<Compose> {
        let mut warnings = Vec::new();
        Compose::load(
            &dir.join("vmcrate-compose.yaml"),
            &crate::envfile::EnvSource::default(),
            &mut warnings,
        )
    }

    fn load_with_vars(content: &str, tag: &str, vars: &[(&str, &str)]) -> Result<Compose> {
        let dir = write_compose(tag, content);
        let env = crate::envfile::EnvSource::from_vars(
            vars.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        let mut warnings = Vec::new();
        Compose::load(&dir.join("vmcrate-compose.yaml"), &env, &mut warnings)
    }

    #[test]
    fn env_interpolates_host_side_fields() {
        let c = load_with_vars(
            "settings:
  prefix: ${PFX:-sb-}
vm:
  - name: ${SVC}
    image: ${IMG}
    cpu: ${CPU:-4}
    mounts: [\"${DIR}/src:work\"]
    provision: [\"${DIR}/init.sh\"]
",
            "envinterp",
            &[("SVC", "web"), ("IMG", "ghcr.io/x/y:1"), ("DIR", "/data")],
        )
        .unwrap();
        assert_eq!(c.prefix.as_deref(), Some("sb-"));
        assert_eq!(c.vms[0].name, "web");
        assert_eq!(c.vms[0].image.as_deref(), Some("ghcr.io/x/y:1"));
        assert_eq!(c.vms[0].cpu.as_deref(), Some("4"));
        assert_eq!(c.vms[0].mounts, vec!["/data/src:work"]);
        assert_eq!(c.vms[0].provision, vec!["/data/init.sh"]);
    }

    #[test]
    fn env_required_variable_names_the_field() {
        let e = load_with_vars(
            "vm:
  - name: web
    image: ${IMG:?set IMG in .env}
",
            "envreq",
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("web: image"), "{e}");
        assert!(e.contains("IMG") && e.contains("set IMG in .env"), "{e}");
    }

    #[test]
    fn env_unset_variable_warns_and_empties() {
        let dir = write_compose(
            "envunset",
            "vm:
  - name: a
    cpu: ${VMCRATE_STACK_TEST_CPU}
",
        );
        let env = crate::envfile::EnvSource::default();
        let mut warnings = Vec::new();
        let c = Compose::load(&dir.join("vmcrate-compose.yaml"), &env, &mut warnings).unwrap();
        assert_eq!(c.vms[0].cpu.as_deref(), Some(""));
        assert!(
            warnings
                .iter()
                .any(|m| m.contains("a: cpu") && m.contains("VMCRATE_STACK_TEST_CPU")),
            "{warnings:?}"
        );
    }
}
