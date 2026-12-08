//! Контекст выполнения: конфиг + состояние + общие хелперы команд.

use crate::config::Config;
use crate::state::State;
use crate::tart;
use anyhow::Result;

pub struct Ctx {
    pub cfg: Config,
    pub state: State,
}

impl Ctx {
    /// Загрузка конфига из окружения + создание каталогов состояния (mkdir -p).
    pub fn from_env() -> Result<Self> {
        let cfg = crate::config::load()?;
        let state = State::new(cfg.state_dir.clone());
        state.ensure()?;
        Ok(Self { cfg, state })
    }

    /// norm_name: добавляем префикс, если пользователь его не указал.
    pub fn norm_name(&self, raw: &str) -> String {
        self.cfg.norm_name(raw)
    }

    /// require_running(): VM запущена и имеет IP.
    pub fn require_running(&self, name: &str) -> Result<String> {
        tart::require_running(&self.cfg, name)
    }
}
