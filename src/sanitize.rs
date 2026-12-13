//! Sanitized mounts: the VM receives an rsync copy of the folder WITHOUT secrets.
//!
//! The host path stays untouched; the copy lives in `$STATE_DIR/sync/<name>/<alias>`
//! and is mounted into the guest read-only — changes never flow back (agent edits
//! should leave via a git remote, as the README recommends). Secrets do not block
//! the mount; they are excluded from the copy: we walk the whole tree (no depth
//! limit, no helper-dir pruning) and feed every finding to rsync.

use crate::config::Config;
use crate::security;
use crate::state::{Mount, State};
use anyhow::{Context, Result, bail};
use std::path::Path;
use std::process::Command;

/// Refresh one sanitized mount copy: `rsync -a --delete` with anchored
/// exclusions for every secret found.
/// Refresh a sanitized, read-only copy of a VM mount while excluding secrets.
pub fn sync_mount(cfg: &Config, state: &State, name: &str, m: &Mount) -> Result<()> {
    security::check_mount_alias(&m.alias)?;
    let dst = state.sync_dir(name, &m.alias);
    std::fs::create_dir_all(&dst)
        .with_context(|| format!("cannot create the copy directory {}", dst.display()))?;

    let mut cmd = Command::new("rsync");
    cmd.args(["-a", "--delete"]);
    for f in security::scan_exclusions(cfg, Path::new(&m.host)) {
        // exclusions are anchored paths from the copy root: "/.env", "/.ssh/id_rsa"
        let Ok(rel) = f.strip_prefix(&m.host) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue; // the root itself matched a pattern — nothing to exclude
        }
        cmd.args(["--exclude", &format!("/{}", rel.display())]);
    }
    cmd.arg("--");
    cmd.arg(format!("{}/", m.host.trim_end_matches('/')));
    cmd.arg(&dst);

    let out = cmd
        .output()
        .context("failed to spawn rsync (bundled with macOS)")?;
    if !out.status.success() {
        bail!(
            "rsync {} -> {}: {}",
            m.host,
            dst.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::split_patterns;
    use std::path::{Path, PathBuf};

    fn cfg() -> Config {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        Config {
            tart_bin: "tart".into(),
            vetu_bin: "vetu".into(),
            micro_bin: "vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: crate::backends::BackendKind::default(),
            locale: crate::i18n::Locale::default(),
            vm_name_prefix: "sandbox-".into(),
            image_macos: String::new(),
            image_linux: String::new(),
            default_os: "macos".into(),
            default_ssh_user: String::new(),
            default_ssh_password: String::new(),
            default_cpu: "4".into(),
            default_memory_mb: "4096".into(),
            default_disk_gb: "60".into(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: vec![],
            ip_wait_seconds: 180,
            secret_patterns: split_patterns(crate::config::DEFAULT_SECRET_PATTERNS),
            secret_policy: crate::config::SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: true,
            state_dir: PathBuf::from(home),
            oauth_raw: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn exclusion_args_are_anchored_relative_paths() {
        // verify the rsync exclusion building via a dry run of scan_exclusions
        let c = cfg();
        let home = std::env::var("HOME").unwrap();
        let dev = Path::new(&home).join("Dev");
        let root = crate::testutil::TempDir::new(&dev, "vmcrate-sanitize-test");
        let proj = root.join("proj");
        std::fs::create_dir_all(proj.join(".ssh")).unwrap();
        std::fs::write(proj.join(".ssh/id_rsa"), "x").unwrap();
        std::fs::write(proj.join(".env"), "A=1").unwrap();
        std::fs::write(proj.join(".env.example"), "A=1").unwrap();
        std::fs::write(proj.join("ok.txt"), "x").unwrap();

        let found = security::scan_exclusions(&c, &proj);
        let rels: Vec<String> = found
            .iter()
            .map(|f| format!("/{}", f.strip_prefix(&proj).unwrap().display()))
            .collect();
        assert!(rels.iter().any(|r| r == "/.ssh"), "{rels:?}");
        assert!(rels.iter().any(|r| r == "/.ssh/id_rsa"), "{rels:?}");
        assert!(rels.iter().any(|r| r == "/.env"), "{rels:?}");
        assert!(
            !rels.iter().any(|r| r.contains(".env.example")),
            ".env.example is not a secret: {rels:?}"
        );

        // without prune: a secret inside node_modules is caught too (unlike the deny scan)
        std::fs::create_dir_all(proj.join("node_modules/pkg")).unwrap();
        std::fs::write(proj.join("node_modules/pkg/key.pem"), "x").unwrap();
        let found2 = security::scan_exclusions(&c, &proj);
        assert!(
            found2
                .iter()
                .any(|f| f.ends_with("node_modules/pkg/key.pem")),
            "the full walk must find secrets inside node_modules"
        );
    }
}
