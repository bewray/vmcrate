//! Mount bookkeeping shared by `create` and `mount add`: security policy,
//! host path resolution, default alias, and the `.mounts` file update.

use crate::config::Config;
use crate::security;
use crate::state::{Mount, State};
use crate::ui;
use anyhow::Result;
use std::path::Path;

/// Register a mount for a VM: validate against the security policy, resolve
/// the host path, default the alias to the directory name, and replace the
/// entry for this host in `<name>.mounts` (bash `add_mount` semantics).
pub fn add_mount(
    cfg: &Config,
    state: &State,
    name: &str,
    host: &str,
    alias: Option<&str>,
    flags: &str,
) -> Result<Mount> {
    security::check_mount(cfg, Path::new(host), flags)?;
    let resolved = std::fs::canonicalize(host)?;
    let alias = match alias {
        Some(a) if !a.is_empty() => a.to_string(),
        // a path was passed instead of a name: use its last component
        _ => resolved
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default(),
    };
    state.add_mount_entry(name, &resolved.to_string_lossy(), &alias, flags)?;
    let suffix = if flags.is_empty() {
        String::new()
    } else {
        format!(" ({flags})")
    };
    let guest = state
        .get_conf(name, "OS", "macos")
        .ok()
        .and_then(|os| crate::platform::GuestOs::parse(&os))
        .unwrap_or(crate::platform::GuestOs::Macos);
    ui::info(format!(
        "mount added: {} -> [{alias}]{suffix} (in the guest: {})",
        resolved.display(),
        guest.guest_mount_path(&alias)
    ));
    Ok(Mount {
        host: resolved.to_string_lossy().to_string(),
        alias,
        flags: flags.to_string(),
    })
}
