//! `net` — guest-to-guest trust pairing (name resolution lives in compose net).

use crate::cli::NetPairAction;
use crate::ctx::Ctx;
use anyhow::Result;

/// Pair or unpair guest-to-guest network trust.
pub fn run(ctx: &Ctx, action: NetPairAction) -> Result<i32> {
    match action {
        NetPairAction::Pair { a, b, push_key } => {
            let a = ctx.normalize_name(&a)?;
            let b = ctx.normalize_name(&b)?;
            crate::net::pair(&ctx.cfg, &ctx.state, &a, &b, push_key)?;
        }
        NetPairAction::Unpair { a, b } => {
            let a = ctx.normalize_name(&a)?;
            let b = ctx.normalize_name(&b)?;
            crate::net::unpair(&ctx.cfg, &ctx.state, &a, &b)?;
        }
    }
    Ok(0)
}
