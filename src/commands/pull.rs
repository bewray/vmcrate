//! `pull` — download a base image into the local cache in advance.

use crate::api;
use crate::ctx::Ctx;
use anyhow::{Result, bail};

/// Download a base image into the local cache.
pub fn run(ctx: &Ctx, image: Option<String>) -> Result<i32> {
    api::backend_host_supported_for_kind(&ctx.cfg, ctx.cfg.backend)?;
    api::require_backend(&ctx.cfg)?;
    let Some(image) = image else {
        bail!("usage: vmcrate pull <OCI image>");
    };
    api::pull(&ctx.cfg, &image)?;
    Ok(0)
}
