//! Versioned, built-in agent kit catalog. Kits are local metadata only; they
//! never resolve images or credentials from a network or external registry.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// A versioned agent configuration tied to a bundled guest profile.
pub struct AgentKit {
    /// Stable catalog identifier.
    pub id: String,
    /// Kit schema version.
    pub version: u32,
    /// Agent executable or integration name.
    pub agent: String,
    /// Repository-relative path to the guest profile manifest.
    pub profile_manifest_path: String,
    /// Fingerprint of the referenced profile.
    pub profile_fingerprint: String,
    /// Digest-pinned guest image.
    pub image_digest: String,
    /// Minimum virtual CPU count.
    pub vcpus: u32,
    /// Minimum memory in MiB.
    pub memory_mib: u32,
    /// Minimum disk size in GiB.
    pub disk_gb: u32,
    /// Network policy required by the kit.
    pub network_policy_id: String,
    /// Human-readable summary.
    pub description: String,
    /// Capabilities required for admission.
    pub required_capabilities: Vec<String>,
}

/// Serialized document returned for the built-in kit catalog.
#[derive(Debug, Serialize)]
pub struct KitCatalogDocument<'a> {
    /// Catalog schema version.
    pub schema_version: u32,
    /// Kit entries and their hashes.
    pub kits: Vec<KitEntry<'a>>,
}

/// A kit and its canonical content hash.
#[derive(Debug, Serialize)]
pub struct KitEntry<'a> {
    #[serde(flatten)]
    /// Referenced catalog kit.
    pub kit: &'a AgentKit,
    /// SHA-256 hash of the canonical kit representation.
    pub hash: String,
}

/// The bundled guest profile a kit may reference. The arm64 Tart profile is
/// the only bundled profile (and the only one with a resolved, digest-pinned
/// base image), so built-in kits stay arm64-only; execution admission remains
/// host-gated (`src/api.rs`).
const KIT_PROFILE_PATHS: [&str; 1] = ["guest/agent-linux-arm64/profile.toml"];

/// Load and validate the built-in agent kits.
pub fn builtin_kits() -> Result<Vec<AgentKit>> {
    let path = crate::run_profile::RunProfile::default_path();
    let profile = crate::run_profile::RunProfile::load(&path)?;
    let profile_manifest_path = "guest/agent-linux-arm64/profile.toml".to_owned();
    let mut kits = Vec::new();
    for (id, agent, description, capabilities) in [
        (
            "codex",
            "codex",
            "Codex in the host-mediated sandbox",
            vec!["host-provider:/v1/responses".to_owned()],
        ),
        (
            "opencode",
            "opencode",
            "OpenCode in the host-mediated sandbox",
            vec!["host-provider:/v1/responses".to_owned()],
        ),
        (
            "codex-local",
            "codex",
            "Codex with a local provider configuration",
            vec!["local-provider".to_owned()],
        ),
    ] {
        let kit = AgentKit {
            id: id.into(),
            version: 1,
            agent: agent.into(),
            profile_manifest_path: profile_manifest_path.clone(),
            profile_fingerprint: profile.fingerprint.clone(),
            image_digest: profile.image_digest.clone(),
            vcpus: profile.minimum_vcpus as u32,
            memory_mib: profile.minimum_memory_mib as u32,
            disk_gb: profile.minimum_disk_gb as u32,
            network_policy_id: profile.network_policy_id.clone(),
            description: description.into(),
            required_capabilities: capabilities,
        };
        validate(&kit)?;
        kits.push(kit);
    }
    Ok(kits)
}

/// Validate a kit against its bundled profile and return that profile.
pub fn validate(kit: &AgentKit) -> Result<crate::run_profile::RunProfile> {
    if kit.version == 0 || !matches!(kit.agent.as_str(), "codex" | "opencode") {
        bail!("invalid kit version or agent");
    }
    if !valid_digest(&kit.image_digest) {
        bail!("kit image digest must be sha256:<64 hex characters>");
    }
    if kit.vcpus == 0 || kit.memory_mib == 0 || kit.disk_gb == 0 {
        bail!("kit resources must be positive");
    }
    let expected = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(&kit.profile_manifest_path);
    if !KIT_PROFILE_PATHS.contains(&kit.profile_manifest_path.as_str()) {
        bail!(
            "built-in kits must use the bundled guest profile ({})",
            KIT_PROFILE_PATHS[0]
        );
    }
    let profile =
        crate::run_profile::RunProfile::load(&expected).context("kit profile validation failed")?;
    if profile.fingerprint != kit.profile_fingerprint || profile.image_digest != kit.image_digest {
        bail!("kit profile fingerprint or image digest mismatch");
    }
    profile.agent(&kit.agent)?;
    if kit.network_policy_id != profile.network_policy_id {
        bail!("kit network policy does not match its profile");
    }
    Ok(profile)
}

fn valid_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Compute a stable SHA-256 hash of a kit's serialized fields.
pub fn canonical_hash(kit: &AgentKit) -> String {
    // Explicit BTreeMap gives a stable lexical key order independent of struct changes.
    let mut map = BTreeMap::<&str, serde_json::Value>::new();
    let value = serde_json::to_value(kit).expect("kit serializes");
    for (key, value) in value.as_object().expect("kit object") {
        map.insert(key, value.clone());
    }
    let bytes = serde_json::to_vec(&map).expect("canonical kit serializes");
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// Build the versioned catalog document for the supplied kits.
pub fn catalog_document(kits: &[AgentKit]) -> KitCatalogDocument<'_> {
    KitCatalogDocument {
        schema_version: 1,
        kits: kits
            .iter()
            .map(|kit| KitEntry {
                kit,
                hash: canonical_hash(kit),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_reuse_profile_and_have_stable_hashes() {
        let kits = builtin_kits().unwrap();
        assert_eq!(
            kits.iter().map(|k| k.id.as_str()).collect::<Vec<_>>(),
            ["codex", "opencode", "codex-local"]
        );
        for kit in &kits {
            validate(kit).unwrap();
            assert_eq!(canonical_hash(kit), canonical_hash(kit));
        }
    }

    #[test]
    fn rejects_profile_or_digest_mismatch() {
        let mut kit = builtin_kits().unwrap().remove(0);
        kit.profile_fingerprint.push('x');
        assert!(validate(&kit).is_err());
        let mut kit = builtin_kits().unwrap().remove(0);
        kit.image_digest = "latest".into();
        assert!(validate(&kit).is_err());
        // Any other bundle path stays rejected outright.
        let mut kit = builtin_kits().unwrap().remove(0);
        kit.profile_manifest_path = "guest/agent-freebsd/profile.toml".into();
        assert!(validate(&kit).is_err());
    }

    #[test]
    fn catalog_json_has_versioned_kits_array_and_strict_entries() {
        let kits = builtin_kits().unwrap();
        let json = serde_json::to_value(catalog_document(&kits)).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["kits"].as_array().unwrap().len(), 3);
        assert!(
            json["kits"][0]["hash"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        let mut value = serde_json::to_value(&kits[0]).unwrap();
        value["unexpected"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<AgentKit>(value).is_err());
    }
}
