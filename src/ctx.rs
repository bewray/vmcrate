//! Execution context: config + state + shared command helpers.

use crate::api;
use crate::config::Config;
use crate::state::State;
use anyhow::Result;

/// Shared resolved configuration and state for a command invocation.
pub struct Ctx {
    /// Loaded user and environment configuration.
    pub cfg: Config,
    /// Filesystem state store.
    pub state: State,
}

impl Ctx {
    /// Load configuration and construct a state handle without creating any
    /// state directories. Used by side-effect-free inspection commands.
    pub fn from_env_read_only() -> Result<Self> {
        let cfg = crate::config::load()?;
        let state = State::with_prefix(cfg.state_dir.clone(), &cfg.vm_name_prefix);
        Ok(Self { cfg, state })
    }

    /// Load the config from the environment and create the state directories (mkdir -p).
    pub fn from_env() -> Result<Self> {
        let cfg = crate::config::load()?;
        // the prefix travels with the state: the "VM not found" error quotes
        // the short name the user typed, so it needs the configured prefix
        let state = State::with_prefix(cfg.state_dir.clone(), &cfg.vm_name_prefix);
        state.ensure()?;
        Ok(Self { cfg, state })
    }

    /// normalize_name: add the prefix unless the user already typed it. The
    /// result is validated here — every name-bearing command goes through
    /// this call, so host path traversal and guest shell metacharacters never
    /// reach the state dir or the guest shell (fail closed).
    pub fn normalize_name(&self, raw: &str) -> Result<String> {
        // Compose projects create exact project-prefixed names. An existing
        // metadata file wins over re-applying the global short-name prefix, so
        // `net pair live-mac-builder live-linux-worker` addresses the real VMs.
        if crate::security::check_vm_name(raw).is_ok() && self.state.conf_file(raw).is_file() {
            return Ok(raw.to_string());
        }
        let full = self.cfg.normalize_name(raw);
        crate::security::check_vm_name(&full)?;
        Ok(full)
    }

    /// require_running(): the VM must be running and have an IP.
    pub fn require_running(&self, name: &str) -> Result<String> {
        api::require_running(&self.config_for_vm(name)?, name)
    }

    /// Configuration with the backend recorded for one VM. Older metadata
    /// keeps using the process-wide backend selection. A per-VM conf naming
    /// a backend removed with the microVM runtime (R0.4c) fails closed with
    /// the specific removal message.
    pub fn config_for_vm(&self, name: &str) -> Result<Config> {
        let mut cfg = self.cfg.clone();
        if self.state.conf_file(name).exists() {
            let conf = self.state.read_conf(name)?;
            if let Some(value) = conf.get("BACKEND") {
                if let Some(message) = crate::backends::BackendKind::removed_backend_error(value) {
                    return Err(anyhow::anyhow!("VM '{name}': {message}"));
                }
                cfg.backend = crate::backends::BackendKind::parse(value)
                    .ok_or_else(|| anyhow::anyhow!("VM '{name}' has unknown BACKEND='{value}'"))?;
            }
        }
        Ok(cfg)
    }
}
