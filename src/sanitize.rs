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
    security::require_host_mount_admission()?;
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
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn cfg(state_dir: &Path) -> Config {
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
            state_dir: state_dir.to_path_buf(),
            oauth_raw: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn scan_returns_paths_relative_to_the_copy_root() {
        // This tests the scanner, not mount admission or rsync invocation.
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("vmcrate-sanitize-{}-{nonce}", std::process::id()));
        // Exclusive and non-recursive: never adopt a colliding temporary path.
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir(&root).unwrap();
        let c = cfg(&root);
        let proj = root.join("proj");
        fs::create_dir(&proj).unwrap();
        fs::create_dir(proj.join(".ssh")).unwrap();
        fs::write(proj.join(".ssh/id_rsa"), "x").unwrap();
        fs::write(proj.join(".env"), "A=1").unwrap();
        fs::write(proj.join(".env.example"), "A=1").unwrap();
        fs::write(proj.join("ok.txt"), "x").unwrap();

        let found = security::scan_exclusions(&c, &proj);
        let relative_paths: Vec<&Path> = found
            .iter()
            .map(|path| path.strip_prefix(&proj).expect("finding under copy root"))
            .collect();
        assert!(relative_paths.contains(&Path::new(".ssh")));
        assert!(relative_paths.contains(&Path::new(".ssh").join("id_rsa").as_path()));
        assert!(relative_paths.contains(&Path::new(".env")));
        assert!(!relative_paths.contains(&Path::new(".env.example")));

        #[cfg(unix)]
        {
            // Retain the original assertion about the Unix filter spelling.
            let anchored: Vec<_> = relative_paths
                .iter()
                .map(|path| format!("/{}", path.display()))
                .collect();
            assert!(anchored.iter().any(|path| path == "/.ssh/id_rsa"));
            assert!(anchored.iter().any(|path| path == "/.ssh"));
            assert!(anchored.iter().any(|path| path == "/.env"));
        }

        // Without prune: a secret inside node_modules is caught too (unlike the deny scan).
        fs::create_dir(proj.join("node_modules")).unwrap();
        fs::create_dir(proj.join("node_modules/pkg")).unwrap();
        fs::write(proj.join("node_modules/pkg/key.pem"), "x").unwrap();
        let found2 = security::scan_exclusions(&c, &proj);
        assert!(
            found2
                .iter()
                .any(|f| f.ends_with(Path::new("node_modules").join("pkg").join("key.pem"))),
            "the full walk must find secrets inside node_modules"
        );
        // Remove only the fixture objects we created. Never recurse into an
        // unexpected directory or adopt a collision; a failed test may leave
        // its uniquely named fixture behind.
        for path in [
            ".ssh/id_rsa",
            ".env",
            ".env.example",
            "ok.txt",
            "node_modules/pkg/key.pem",
        ] {
            fs::remove_file(proj.join(path)).unwrap();
        }
        for path in [".ssh", "node_modules/pkg", "node_modules"] {
            fs::remove_dir(proj.join(path)).unwrap();
        }
        fs::remove_dir(proj).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
