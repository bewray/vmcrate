//! Execution context: config + state + shared command helpers.

use crate::api;
use crate::config::Config;
use crate::state::State;
use anyhow::Result;

pub struct Ctx {
    pub cfg: Config,
    pub state: State,
}

impl Ctx {
    /// Load the config from the environment and create the state directories (mkdir -p).
    pub fn from_env() -> Result<Self> {
        let cfg = crate::config::load()?;
        let state = State::new(cfg.state_dir.clone());
        state.ensure()?;
        Ok(Self { cfg, state })
    }

    /// normalize_name: add the prefix unless the user already typed it. The
    /// result is validated here — every name-bearing command goes through
    /// this call, so host path traversal and guest shell metacharacters never
    /// reach the state dir or the guest shell (fail closed).
    pub fn normalize_name(&self, raw: &str) -> Result<String> {
        let full = self.cfg.normalize_name(raw);
        crate::security::check_vm_name(&full)?;
        Ok(full)
    }

    /// require_running(): the VM must be running and have an IP.
    pub fn require_running(&self, name: &str) -> Result<String> {
        api::require_running(&self.cfg, name)
    }
}
