//! `init` — verify tart and generate the sandbox SSH key.

use crate::api;
use crate::ctx::Ctx;
use crate::i18n;
use crate::ui;
use anyhow::{Context, Result, bail};
use std::process::{Command, Stdio};

pub fn run(ctx: &Ctx, selected: Option<&str>) -> Result<i32> {
    let mut cfg = ctx.cfg.clone();
    if let Some(value) = selected {
        cfg.backend = crate::backends::BackendKind::parse(value).ok_or_else(|| {
            anyhow::anyhow!("unknown backend '{value}' (expected tart or vetu/microvm)")
        })?;
    }
    let available = api::available_backends(&cfg);
    if let Err(error) = api::require_backend(&cfg) {
        if !available.is_empty() {
            bail!(
                "{}; detected available backends: {}. Choose one with `vmcrate init --backend <name>`",
                error,
                available
                    .iter()
                    .map(crate::backends::BackendKind::as_conf)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        return Err(error);
    }
    if !available.is_empty() {
        ui::info(format!(
            "available backends: {} (select and save one with `vmcrate init --backend <name>`)",
            available
                .iter()
                .map(crate::backends::BackendKind::as_conf)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if selected.is_some() {
        persist_backend(cfg.backend)?;
    }
    ui::info(i18n::t_params(
        "init.backend_version",
        &[
            ("backend", cfg.backend.as_conf()),
            ("version", &api::version(&cfg)),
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

fn persist_backend(backend: crate::backends::BackendKind) -> Result<()> {
    let path = crate::platform::home_dir().join(".config/vmcrate/config.toml");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut source = std::fs::read_to_string(&path).unwrap_or_default();
    let mut replaced = false;
    let mut lines = Vec::new();
    let mut in_section = false;
    for line in source.lines() {
        if line.trim_start().starts_with('[') {
            in_section = true;
        }
        if !line.trim_start().starts_with('#')
            && !in_section
            && let Some((key, _)) = line.split_once('=')
            && key.trim() == "backend"
        {
            lines.push(format!("backend = \"{}\"", backend.as_conf()));
            replaced = true;
        } else {
            lines.push(line.to_string());
        }
    }
    if !replaced {
        let insert_at = lines
            .iter()
            .position(|l| l.trim_start().starts_with('['))
            .unwrap_or(lines.len());
        lines.insert(insert_at, format!("backend = \"{}\"", backend.as_conf()));
    }
    source = lines.join("\n");
    source.push('\n');
    crate::fsx::write_atomic(&path, &source, 0o600)
}
