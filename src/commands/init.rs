//! `init` — verify tart and generate the sandbox SSH key.

use crate::api;
use crate::ctx::Ctx;
use crate::i18n;
use crate::ui;
use anyhow::{Context, Result, bail};
use std::process::{Command, Stdio};

pub fn run(ctx: &Ctx) -> Result<i32> {
    api::require_backend(&ctx.cfg)?;
    ui::info(i18n::t_params(
        "init.backend_version",
        &[
            ("backend", ctx.cfg.backend.as_conf()),
            ("version", &api::version(&ctx.cfg)),
        ],
    ));

    let key = ctx.state.ssh_key();
    if !key.is_file() {
        let status = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .args(["-C", "vmcrate"])
            .stdout(Stdio::null())
            .status()
            .context("failed to spawn ssh-keygen")?;
        if !status.success() {
            bail!("ssh-keygen failed ({status})");
        }
        ui::info(i18n::t_params(
            "init.key_generated",
            &[("path", &key.display().to_string())],
        ));
    } else {
        ui::info(i18n::t_params(
            "init.key_exists",
            &[("path", &key.display().to_string())],
        ));
    }
    ui::info(i18n::t_params(
        "init.mount_whitelist",
        &[("roots", &ctx.cfg.allowed_mount_roots_raw)],
    ));
    ui::info(i18n::t("init.done_next"));
    Ok(0)
}
