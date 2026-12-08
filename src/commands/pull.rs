//! `pull` — download a base image into the local cache in advance.

use crate::ctx::Ctx;
use crate::tart;
use anyhow::{Result, bail};

pub fn run(ctx: &Ctx, image: Option<String>) -> Result<i32> {
    tart::require_tart(&ctx.cfg)?;
    let Some(image) = image else {
        bail!("usage: tartctl pull <OCI image>");
    };
    tart::pull(&ctx.cfg, &image)?;
    Ok(0)
}
