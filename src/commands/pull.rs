//! `pull` — скачать базовый образ в локальный кеш заранее.

use crate::ctx::Ctx;
use crate::tart;
use anyhow::{Result, bail};

pub fn run(ctx: &Ctx, image: Option<String>) -> Result<i32> {
    tart::require_tart(&ctx.cfg)?;
    let Some(image) = image else {
        bail!("usage: tartctl pull <OCI-образ>");
    };
    tart::pull(&ctx.cfg, &image)?;
    Ok(0)
}
