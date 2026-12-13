//! Validation for the pinned guest run profile (Linux ARM64 Tart).

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// The bundled profiles this build can load, pinned by id. Recognizing a
/// profile here never admits a backend/OS tuple for execution — admission
/// stays host-gated (`src/api.rs`, `src/platform.rs`) and every other
/// invariant below is per-profile strict.
const PROFILE_ARM64: &str = "agent-linux-arm64";

#[derive(Debug, Clone)]
pub struct RunProfile {
    pub id: String,
    pub manifest_path: PathBuf,
    pub profile_dir: PathBuf,
    pub image_reference: String,
    pub image_digest: String,
    pub minimum_vcpus: u64,
    pub minimum_memory_mib: u64,
    pub minimum_disk_gb: u64,
    pub minimum_root_free_gib: u64,
    pub agents: BTreeMap<String, AgentRuntime>,
    /// Tart-only: the pinned Guest Agent .deb required in the arm64 base
    /// image.
    pub tart_guest_agent_version: Option<String>,
    pub tart_guest_agent_sha256: Option<String>,
    pub session_transport: String,
    pub network_policy_id: String,
    pub bootstrap_entrypoint: PathBuf,
    pub ready_probe: PathBuf,
    pub workspace_root: PathBuf,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRuntime {
    pub version: String,
    pub url: String,
    pub sha256: String,
    pub license: String,
    pub binary: String,
    pub ready_probe: String,
    pub archive_member: String,
    pub primary: bool,
}

impl RunProfile {
    pub fn default_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("guest/agent-linux-arm64/profile.toml")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let manifest_path = fs::canonicalize(path)
            .with_context(|| format!("cannot resolve run profile {}", path.display()))?;
        let bytes = fs::read(&manifest_path)?;
        let source = std::str::from_utf8(&bytes).context("run profile is not UTF-8")?;
        let doc: toml::Value = toml::from_str(source).context("invalid TOML run profile")?;
        let field = |key: &str| -> Result<&str> {
            doc.get(key)
                .and_then(toml::Value::as_str)
                .ok_or_else(|| anyhow!("run profile is missing string field '{key}'"))
        };
        let nested_string = |table: &str, key: &str| -> Result<&str> {
            doc.get(table)
                .and_then(|v| v.get(key))
                .and_then(toml::Value::as_str)
                .ok_or_else(|| anyhow!("run profile is missing string field '{table}.{key}'"))
        };
        let nested_int = |table: &str, key: &str| -> Result<u64> {
            doc.get(table)
                .and_then(|v| v.get(key))
                .and_then(toml::Value::as_integer)
                .and_then(|v| u64::try_from(v).ok())
                .ok_or_else(|| {
                    anyhow!("run profile is missing positive integer field '{table}.{key}'")
                })
        };
        if doc.get("schema").and_then(toml::Value::as_integer) != Some(1) {
            bail!("unsupported run profile schema (expected 1)");
        }
        let id = field("id")?;
        let (expected_host_os, expected_host_arch, expected_backend, expected_guest_arch) = match id
        {
            PROFILE_ARM64 => ("macos", "arm64", "tart", "aarch64"),
            other => bail!("unsupported run profile id '{other}'; expected {PROFILE_ARM64}"),
        };
        if nested_string("host", "os")? != expected_host_os
            || nested_string("host", "arch")? != expected_host_arch
            || nested_string("backend", "kind")? != expected_backend
            || nested_string("guest", "os")? != "ubuntu"
            || nested_string("guest", "release")? != "24.04"
            || nested_string("guest", "arch")? != expected_guest_arch
        {
            bail!(
                "run profile does not describe a supported guest tuple for '{id}' \
                 (expected {expected_host_os}/{expected_host_arch} + {expected_backend} + \
                 Ubuntu 24.04/{expected_guest_arch})"
            );
        }
        let image_reference = nested_string("base_image", "reference")?.to_owned();
        let image_digest = nested_string("base_image", "digest")?.to_owned();
        if !valid_sha256_prefixed(&image_digest)
            || !image_reference.ends_with(&format!("@{image_digest}"))
        {
            bail!("run profile base image must use its immutable SHA-256 digest reference");
        }
        if doc
            .get("credentials")
            .and_then(|v| v.get("embedded"))
            .and_then(toml::Value::as_bool)
            != Some(false)
        {
            bail!("run profile must not embed credentials");
        }
        let agents_table = doc
            .get("agents")
            .and_then(toml::Value::as_table)
            .ok_or_else(|| anyhow!("run profile is missing [agents]"))?;
        let mut agents = BTreeMap::new();
        for name in ["codex", "opencode"] {
            let entry = agents_table
                .get(name)
                .ok_or_else(|| anyhow!("run profile is missing [agents.{name}]"))?;
            let value = |key: &str| -> Result<String> {
                entry
                    .get(key)
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow!("run profile is missing agents.{name}.{key}"))
            };
            let runtime = AgentRuntime {
                version: value("version")?,
                url: value("url")?,
                sha256: value("sha256")?,
                license: value("license")?,
                binary: value("binary")?,
                ready_probe: value("ready_probe")?,
                archive_member: value("archive_member")?,
                primary: entry
                    .get("primary")
                    .and_then(toml::Value::as_bool)
                    .ok_or_else(|| anyhow!("run profile is missing agents.{name}.primary"))?,
            };
            if !valid_sha256(&runtime.sha256)
                || !runtime.url.starts_with("https://")
                || runtime.license.is_empty()
                || !runtime.binary.starts_with("/usr/local/bin/")
                || Path::new(&runtime.binary)
                    .components()
                    .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
                || runtime.ready_probe != format!("{name}-version")
                || runtime.archive_member.is_empty()
                || Path::new(&runtime.archive_member).is_absolute()
                || Path::new(&runtime.archive_member)
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_)))
            {
                bail!("run profile has invalid artifact or probe fields for agent '{name}'");
            }
            agents.insert(name.to_owned(), runtime);
        }
        if !agents["codex"].primary || agents["opencode"].primary {
            bail!("run profile must mark Codex primary and OpenCode secondary");
        }
        // The control channel's required-in-base asset: the Tart Guest Agent
        // .deb for arm64 (`tart exec`).
        let (tart_guest_agent_version, tart_guest_agent_sha256) = {
            let tart_guest_agent = doc
                .get("bootstrap")
                .and_then(|v| v.get("tart_guest_agent"))
                .ok_or_else(|| anyhow!("run profile is missing bootstrap.tart_guest_agent"))?;
            let version = tart_guest_agent
                .get("version")
                .and_then(toml::Value::as_str)
                .ok_or_else(|| {
                    anyhow!("run profile is missing bootstrap.tart_guest_agent.version")
                })?
                .to_owned();
            let sha256 = tart_guest_agent
                .get("sha256")
                .and_then(toml::Value::as_str)
                .ok_or_else(|| anyhow!("run profile is missing bootstrap.tart_guest_agent.sha256"))?
                .to_owned();
            if !valid_sha256(&sha256)
                || tart_guest_agent
                    .get("required_in_base")
                    .and_then(toml::Value::as_bool)
                    != Some(true)
                || !tart_guest_agent
                    .get("url")
                    .and_then(toml::Value::as_str)
                    .is_some_and(|url| url.starts_with("https://"))
                || !tart_guest_agent
                    .get("distribution")
                    .and_then(toml::Value::as_str)
                    .is_some_and(|rule| rule.contains("runtime-user-download-only"))
            {
                bail!(
                    "run profile requires a checksummed Tart Guest Agent present in the base image"
                );
            }
            (Some(version), Some(sha256))
        };
        let bootstrap_entrypoint = checked_asset(&manifest_path, &doc, "bootstrap", "entrypoint")?;
        let ready_probe = checked_asset(&manifest_path, &doc, "commands", "ready_probe")?;
        let workspace_root = PathBuf::from(nested_string("paths", "workspace_root")?);
        if workspace_root != Path::new("/var/lib/vmcrate/workspaces") {
            bail!("run profile workspace root must be /var/lib/vmcrate/workspaces");
        }
        let session_transport = nested_string("commands", "session_transport")?.to_owned();
        if agents.get("codex").map(|agent| agent.binary.as_str()) != Some("/usr/local/bin/codex")
            || agents.get("opencode").map(|agent| agent.binary.as_str())
                != Some("/usr/local/bin/opencode")
            || session_transport != "tmux"
        {
            bail!("run profile agent command or session transport is unsupported");
        }
        let network_policy_id = nested_string("network", "policy_id")?.to_owned();
        let network = doc
            .get("network")
            .ok_or_else(|| anyhow!("run profile is missing network policy"))?;
        if network_policy_id != "host-mediated-v1"
            || network
                .get("direct_guest_egress")
                .and_then(toml::Value::as_bool)
                != Some(false)
            || network
                .get("protocol_version")
                .and_then(toml::Value::as_integer)
                != Some(1)
        {
            bail!("unsupported run network policy profile '{network_policy_id}'");
        }
        if nested_string("network", "host_port_bind_default")? != "127.0.0.1"
            || !nested_string("commands", "execution_transport")?.contains("tart exec")
            || nested_string("commands", "agent_default")? != "codex"
        {
            bail!(
                "run profile must use the Tart Guest Agent transport and loopback-only host listeners"
            );
        }
        let credential_policy = nested_string("credentials", "long_lived_provider_credentials")?;
        if !credential_policy.to_ascii_lowercase().contains("never") {
            bail!("run profile must not provision long-lived provider credentials");
        }
        if nested_string("provider_defaults", "wire_api")? != "responses"
            || !nested_string("provider_defaults", "guest_auth")?.contains("dummy-key only")
            || !nested_string("provider_defaults", "credential_store")?.contains("host-only")
        {
            bail!(
                "run profile provider defaults must use host-only credentials and guest dummy auth"
            );
        }
        let minimum_vcpus = nested_int("requirements", "minimum_vcpus")?;
        let minimum_memory_mib = nested_int("requirements", "minimum_memory_mib")?;
        let minimum_disk_gb = nested_int("base_image", "minimum_disk_gb")?;
        let minimum_root_free_gib = nested_int("requirements", "minimum_root_free_gib")?;
        if minimum_vcpus == 0
            || minimum_memory_mib == 0
            || minimum_disk_gb == 0
            || minimum_root_free_gib == 0
        {
            bail!("run profile resource minimums must be positive");
        }
        let mut fingerprint = Sha256::new();
        fingerprint.update(&bytes);
        fingerprint.update(fs::read(&bootstrap_entrypoint)?);
        fingerprint.update(fs::read(&ready_probe)?);
        Ok(Self {
            id: id.to_owned(),
            manifest_path: manifest_path.clone(),
            profile_dir: manifest_path
                .parent()
                .unwrap_or(Path::new("."))
                .to_path_buf(),
            image_reference,
            image_digest,
            minimum_vcpus,
            minimum_memory_mib,
            minimum_disk_gb,
            minimum_root_free_gib,
            agents,
            tart_guest_agent_version,
            tart_guest_agent_sha256,
            session_transport,
            network_policy_id,
            bootstrap_entrypoint,
            ready_probe,
            workspace_root,
            fingerprint: format!("sha256:{:x}", fingerprint.finalize()),
        })
    }

    pub fn agent(&self, name: &str) -> Result<&AgentRuntime> {
        self.agents
            .get(name)
            .ok_or_else(|| anyhow!("run profile does not support agent '{name}'"))
    }
}

fn valid_sha256_prefixed(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(valid_sha256)
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn safe_relative(manifest: &Path, value: &str) -> Result<PathBuf> {
    let path = Path::new(value);
    if path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        bail!("run profile asset path must be a safe relative path: {value}");
    }
    let full = manifest.parent().unwrap_or(Path::new(".")).join(path);
    let canonical = fs::canonicalize(&full)
        .with_context(|| format!("missing run profile asset {}", full.display()))?;
    let root = manifest.parent().unwrap_or(Path::new("."));
    if !canonical.starts_with(root) || !canonical.is_file() {
        bail!("run profile asset escapes its profile directory or is not a file: {value}");
    }
    Ok(canonical)
}

fn checked_asset(manifest: &Path, doc: &toml::Value, table: &str, key: &str) -> Result<PathBuf> {
    checked_asset_at(manifest, doc, &[table, key])
}

/// Checksum-verify an asset table reached from the manifest root by `keys`
/// (e.g. `["bootstrap", "entrypoint"]`): the leaf must carry
/// `path` / `sha256`, the path must resolve strictly inside the profile
/// directory, and the bytes must hash to the pinned digest.
fn checked_asset_at(manifest: &Path, doc: &toml::Value, keys: &[&str]) -> Result<PathBuf> {
    let label = keys.join(".");
    let mut asset = doc;
    for key in keys {
        asset = asset
            .get(key)
            .ok_or_else(|| anyhow!("run profile is missing {label}"))?;
    }
    let path = asset
        .get("path")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| anyhow!("run profile is missing {label}.path"))?;
    let digest = asset
        .get("sha256")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| anyhow!("run profile is missing {label}.sha256"))?;
    if !valid_sha256(digest) {
        bail!("run profile asset checksum is not 64 hexadecimal characters: {label}");
    }
    let resolved = safe_relative(manifest, path)?;
    let bytes = fs::read(&resolved)?;
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if actual != digest.to_ascii_lowercase() {
        bail!("run profile asset checksum mismatch: {path}");
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn bundled_profile_has_pinned_supported_tuple_and_assets() {
        let profile = RunProfile::load(&RunProfile::default_path()).unwrap();
        assert_eq!(profile.id, "agent-linux-arm64");
        assert!(profile.image_reference.contains(&profile.image_digest));
        assert!(profile.bootstrap_entrypoint.is_file());
        assert!(profile.ready_probe.is_file());
        assert_eq!(profile.minimum_vcpus, 2);
        assert!(profile.fingerprint.starts_with("sha256:"));
    }

    #[test]
    fn profile_parser_checks_artifact_pins_and_profile_assets() {
        let root = std::env::temp_dir().join(format!(
            "vmcrate-profile-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let bootstrap = b"bootstrap test asset\n";
        let readiness = b"readiness test asset\n";
        fs::write(root.join("bootstrap.sh"), bootstrap).unwrap();
        fs::write(root.join("ready-probe.sh"), readiness).unwrap();
        let image_digest = format!("sha256:{}", "a".repeat(64));
        let opencode_digest = "b".repeat(64);
        let codex_digest = "d".repeat(64);
        let tga_digest = "c".repeat(64);
        let manifest = format!(
            r#"
schema = 1
id = "agent-linux-arm64"
[host]
os = "macos"
arch = "arm64"
[backend]
kind = "tart"
[guest]
os = "ubuntu"
release = "24.04"
arch = "aarch64"
[base_image]
reference = "registry.example/image@{image_digest}"
digest = "{image_digest}"
minimum_disk_gb = 40
[requirements]
minimum_vcpus = 2
minimum_memory_mib = 4096
minimum_root_free_gib = 8
[bootstrap]
apt_snapshot = "snapshot"
[agents.codex]
version = "0.175.0"
url = "https://example.invalid/codex.tar.gz"
sha256 = "{codex_digest}"
license = "Apache-2.0"
binary = "/usr/local/bin/codex"
ready_probe = "codex-version"
archive_member = "bin/codex"
primary = true
[agents.opencode]
version = "2.5.1"
url = "https://example.invalid/opencode.tar.gz"
sha256 = "{opencode_digest}"
license = "MIT"
binary = "/usr/local/bin/opencode"
ready_probe = "opencode-version"
archive_member = "opencode"
primary = false
[bootstrap.tart_guest_agent]
version = "0.15.0"
url = "https://example.invalid/agent.deb"
sha256 = "{tga_digest}"
distribution = "runtime-user-download-only"
required_in_base = true
[bootstrap.entrypoint]
path = "bootstrap.sh"
sha256 = "{:x}"
[commands]
agent_default = "codex"
session_transport = "tmux"
execution_transport = "Tart Guest Agent / tart exec"
[commands.ready_probe]
path = "ready-probe.sh"
sha256 = "{:x}"
[network]
policy_id = "host-mediated-v1"
direct_guest_egress = false
protocol_version = 1
host_port_bind_default = "127.0.0.1"
[provider_defaults]
wire_api = "responses"
credential_store = "host-only state/broker/providers/provider.credential"
guest_auth = "dummy-key only"
[paths]
workspace_root = "/var/lib/vmcrate/workspaces"
[credentials]
embedded = false
long_lived_provider_credentials = "never provisioned"
"#,
            Sha256::digest(bootstrap),
            Sha256::digest(readiness),
        );
        fs::write(root.join("profile.toml"), manifest).unwrap();
        let profile = RunProfile::load(&root.join("profile.toml")).unwrap();
        assert_eq!(profile.image_digest, image_digest);
        assert_eq!(profile.agent("opencode").unwrap().sha256, opencode_digest);
        assert_eq!(profile.agent("codex").unwrap().sha256, codex_digest);
        assert_eq!(
            profile.tart_guest_agent_sha256.as_deref(),
            Some(&*tga_digest)
        );
        assert!(profile.fingerprint.starts_with("sha256:"));
        fs::remove_dir_all(root).unwrap();
    }
}
