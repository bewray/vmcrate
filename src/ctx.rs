//! Execution context: config + state + shared command helpers.

use crate::config::Config;
use crate::state::State;
use crate::tart;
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

    /// norm_name: add the prefix unless the user already typed it.
    pub fn norm_name(&self, raw: &str) -> String {
        self.cfg.norm_name(raw)
    }

    /// require_running(): the VM must be running and have an IP.
    pub fn require_running(&self, name: &str) -> Result<String> {
        tart::require_running(&self.cfg, name)
    }
}
