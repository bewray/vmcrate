//! `secret` — set | setf | list | rm | push | wipe for VM secrets.

use crate::cli::SecretAction;
use crate::ctx::Ctx;
use crate::ui;
use anyhow::{Context as _, Result};
use std::io::Read;

/// Set, list, remove, push, or wipe VM secrets.
pub fn run(ctx: &Ctx, raw_name: &str, action: Option<SecretAction>) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    match action.unwrap_or(SecretAction::List) {
        SecretAction::Set { key } => {
            // the value never goes through argv — it arrives on stdin
            let mut value = Vec::new();
            std::io::stdin()
                .lock()
                .read_to_end(&mut value)
                .context("cannot read the secret value from stdin")?;
            // a trailing newline from `echo … |` is not part of the secret
            while value.last() == Some(&b'\n') || value.last() == Some(&b'\r') {
                value.pop();
            }
            let size = crate::secrets::store_bytes(&ctx.state, &name, &key, &value)?;
            crate::logging::audit("secret_set", &name, &format!("{key} ({size} bytes)"));
            ui::info(format!(
                "secret '{key}' stored ({size} bytes) — deliver it: vmcrate secret {name} push"
            ));
        }
        SecretAction::Setf { key, file } => {
            let value = std::fs::read(&file).with_context(|| format!("cannot read {file}"))?;
            let size = crate::secrets::store_bytes(&ctx.state, &name, &key, &value)?;
            crate::logging::audit(
                "secret_set",
                &name,
                &format!("{key} ({size} bytes, from file)"),
            );
            ui::info(format!(
                "secret '{key}' stored from {file} ({size} bytes) — deliver it: vmcrate secret {name} push"
            ));
        }
        SecretAction::List => {
            let items = crate::secrets::list_checked(&ctx.state, &name)?;
            if items.is_empty() {
                ui::info(format!("no secrets stored for '{name}'"));
                return Ok(0);
            }
            println!("NAME  SIZE");
            for (k, size) in items {
                println!("{k}  {size}");
            }
        }
        SecretAction::Rm { key } => {
            if !crate::secrets::remove(&ctx.state, &name, &key)? {
                ui::info(format!("secret '{key}' not found"));
                return Ok(0);
            }
            crate::logging::audit("secret_removed", &name, &key);
            ui::info(format!("secret '{key}' removed from the host"));
            // the guest copy is best effort: a stopped VM simply has none
            match crate::secrets::remove_in_guest(&ctx.cfg, &ctx.state, &name, &key) {
                Ok(true) => ui::info(format!("guest copy of '{key}' removed")),
                Ok(false) => {}
                Err(e) => ui::warn(format!("the guest copy was not removed: {e:#}")),
            }
        }
        SecretAction::Push { key } => {
            let pushed = crate::secrets::push(&ctx.cfg, &ctx.state, &name, key.as_deref())?;
            ui::info(format!(
                "pushed {} secret(s): {}",
                pushed.len(),
                pushed.join(", ")
            ));
        }
        SecretAction::Wipe => {
            crate::secrets::wipe(&ctx.cfg, &ctx.state, &name)?;
            ui::info(format!(
                "every delivered secret removed from the guest: {name}"
            ));
        }
    }
    Ok(0)
}
