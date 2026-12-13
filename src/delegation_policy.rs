//! Host-owned limits for guest requests to delegate work to micro VMs.
#![allow(dead_code)]
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DelegationPolicy {
    pub max_concurrent_micro: u32,
    pub max_cpu: u32,
    pub max_memory_mb: u32,
    pub wall_clock_budget_secs: u64,
    pub image_allowlist: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRequest {
    pub idempotency_key: String,
    pub image_digest: String,
    pub cmd: Vec<String>,
    pub cpu: u32,
    pub memory_mb: u32,
    pub owner_run_id: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EffectiveSpec {
    pub image_digest: String,
    pub cpu: u32,
    pub memory_mb: u32,
    pub cmd: Vec<String>,
    pub owner_run_id: String,
    pub idempotency_key: String,
}

impl DelegationPolicy {
    pub fn from_toml(src: &str) -> Result<Self> {
        let policy: Self = toml::from_str(src).context("invalid delegation policy TOML")?;
        policy.validate_config()?;
        Ok(policy)
    }
    pub fn load(path: &Path) -> Result<Self> {
        Self::from_toml(&fs::read_to_string(path).context("cannot read delegation policy")?)
    }
    fn validate_config(&self) -> Result<()> {
        if self.max_concurrent_micro == 0
            || self.max_cpu == 0
            || self.max_memory_mb == 0
            || self.wall_clock_budget_secs == 0
        {
            bail!("delegation policy limits must be positive");
        }
        if self.image_allowlist.iter().any(|d| !valid_digest(d)) {
            bail!("delegation image allowlist entries must be sha256 digests");
        }
        Ok(())
    }
    pub fn validate_request(&self, req: &DelegationRequest) -> Result<EffectiveSpec> {
        if !valid_digest(&req.image_digest) {
            bail!("delegation image digest must use sha256:");
        }
        if !self.image_allowlist.contains(&req.image_digest) {
            bail!("delegation image digest is not allowlisted");
        }
        if req.cpu == 0 || req.cpu > self.max_cpu {
            bail!("delegation CPU request exceeds policy");
        }
        if req.memory_mb == 0 || req.memory_mb > self.max_memory_mb {
            bail!("delegation memory request exceeds policy");
        }
        if req.cmd.is_empty() || req.cmd.iter().any(|s| s.is_empty() || s.contains('\0')) {
            bail!("delegation command must be non-empty");
        }
        if !valid_id(&req.idempotency_key) || !valid_id(&req.owner_run_id) {
            bail!("delegation ID is invalid");
        }
        Ok(EffectiveSpec {
            image_digest: req.image_digest.clone(),
            cpu: req.cpu,
            memory_mb: req.memory_mb,
            cmd: req.cmd.clone(),
            owner_run_id: req.owner_run_id.clone(),
            idempotency_key: req.idempotency_key.clone(),
        })
    }
}
pub(crate) fn valid_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}
pub(crate) fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
pub(crate) fn unix_now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow!(e))?
        .as_secs())
}
