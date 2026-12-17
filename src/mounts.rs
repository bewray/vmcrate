//! Mount bookkeeping shared by `create` and `mount add`: the spec syntax,
//! security policy, host path resolution, default alias, and the `.mounts`
//! file update.

use crate::config::Config;
use crate::security;
use crate::state::{Mount, State};
use crate::ui;
use anyhow::{Result, bail};
use std::collections::BTreeSet;
use std::path::Path;

/// A mount spec after parsing `PATH[:ALIAS][:ro][:force][:sanitize]` — one
/// syntax for both `create --mount` and `mount add` (`force` is the
/// knowing-risk bypass of the secret policy, honored by check_mount).
pub struct MountSpec {
    pub host: String,
    pub alias: String,
    pub flags: String,
}

/// Parse the repeatable mount syntax; every path must exist.
pub fn parse_mount_specs(specs: &[String]) -> Result<Vec<MountSpec>> {
    let mut out = Vec::new();
    for spec in specs {
        if spec.is_empty() {
            continue;
        }
        let mut parts = split_mount_spec(spec);
        let mut flag_tokens: Vec<&str> = Vec::new();
        while matches!(
            parts.last(),
            Some(&"ro") | Some(&"force") | Some(&"sanitize")
        ) {
            flag_tokens.insert(0, parts.pop().unwrap());
        }
        let flags = flag_tokens.join(",");
        let (host, alias) = match parts.len() {
            1 => (parts[0], ""),
            2 => (parts[0], parts[1]),
            _ => bail!(
                "mount '{spec}': ':' in the path is not supported (format: PATH[:ALIAS][:ro][:force][:sanitize])"
            ),
        };
        if !Path::new(host).is_dir() {
            bail!("mount '{host}': the path does not exist or is not a directory");
        }
        out.push(MountSpec {
            host: host.to_string(),
            alias: alias.to_string(),
            flags,
        });
    }
    Ok(out)
}

// Only a Windows drive-absolute prefix reserves a colon. Every later colon
// still starts a suffix; alternate data streams are not part of the host path.
fn split_mount_spec(spec: &str) -> Vec<&str> {
    #[cfg(windows)]
    if matches!(
        spec.as_bytes(),
        [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic()
    ) {
        return match spec[2..].split_once(':') {
            Some((host_tail, suffix)) => std::iter::once(&spec[..2 + host_tail.len()])
                .chain(suffix.split(':'))
                .collect(),
            None => vec![spec],
        };
    }
    spec.split(':').collect()
}

/// Two specs of one call must not share an alias: tart attaches shared folders
/// by name, a duplicate would silently shadow the first one. Empty aliases are
/// fine — the real alias is derived from the directory name later.
pub fn check_alias_collisions(specs: &[MountSpec]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for s in specs {
        if s.alias.is_empty() {
            continue;
        }
        if !seen.insert(s.alias.as_str()) {
            bail!(
                "mount '{}': alias '{}' is used twice in this call — give one of them an explicit alias",
                s.host,
                s.alias
            );
        }
    }
    Ok(())
}

/// Register a mount for a VM: validate against the security policy, resolve
/// the host path, default the alias to the directory name, and replace the
/// entry for this host in `<name>.mounts`.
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
    let resolved_s = resolved.to_string_lossy().to_string();
    let alias = match alias {
        Some(a) if !a.is_empty() => a.to_string(),
        // a path was passed instead of a name: use its last component
        _ => resolved
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default(),
    };
    // an alias must keep mapping to exactly one host, also across restarts:
    // a second --dir with the same name would shadow the first
    security::check_mount_alias(&alias)?;
    for existing in state.read_mounts(name) {
        if existing.alias == alias && existing.host != resolved_s {
            bail!(
                "alias '{alias}' is already used by {} — remove it first: vmcrate mount {name} remove --alias {alias}",
                existing.host
            );
        }
    }
    state.add_mount_entry(name, &resolved_s, &alias, flags)?;
    let suffix = if flags.is_empty() {
        String::new()
    } else {
        format!(" ({flags})")
    };
    let guest = state
        .conf_value(name, "OS", &cfg.default_os)
        .ok()
        .and_then(|os| crate::platform::GuestOs::parse(&os))
        .unwrap_or(crate::platform::GuestOs::Macos);
    ui::info(format!(
        "mount added: {} -> [{alias}]{suffix} (in the guest: {})",
        resolved.display(),
        guest.guest_mount_path(&alias)
    ));
    Ok(Mount {
        host: resolved_s,
        alias,
        flags: flags.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(host: &str, alias: &str, flags: &str) -> MountSpec {
        MountSpec {
            host: host.to_string(),
            alias: alias.to_string(),
            flags: flags.to_string(),
        }
    }

    #[test]
    fn force_flag_token_parses() {
        // `:force` is the create-time knowing-risk bypass (`mount add --force`
        // is not available before the VM exists); it must parse like ro/sanitize
        let dir = std::env::temp_dir().join(format!("vmcrate-force-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().to_string();
        std::fs::create_dir_all(dir.join("d")).unwrap();

        let specs = parse_mount_specs(&[format!("{}:a:force", p("d"))]).unwrap();
        assert_eq!(specs[0].flags, "force");
        let specs = parse_mount_specs(&[format!("{}:a:ro:force", p("d"))]).unwrap();
        assert_eq!(specs[0].flags, "ro,force");
        let specs = parse_mount_specs(&[format!("{}:force:sanitize", p("d"))]).unwrap();
        assert_eq!(specs[0].flags, "force,sanitize");
        // the trailing-token rule stays strict for anything else
        assert!(parse_mount_specs(&[format!("{}:a:rw", p("d"))]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn drive_absolute_mounts_keep_host_and_suffix() {
        let temp = crate::testutil::TempDir::new(&std::env::temp_dir(), "vmcrate drive mount");
        let host = temp.path().to_str().expect("test temp path must be UTF-8");
        let backslash = host.replace('/', "\\");
        let slash = host.replace('\\', "/");
        for path in [&backslash, &slash] {
            assert!(Path::new(path).is_absolute(), "test temp path: {path}");
            let mut plain = parse_mount_specs(std::slice::from_ref(path)).unwrap();
            let plain = plain.pop().unwrap();
            assert_eq!(plain.host, *path);
            assert!(plain.alias.is_empty());
            assert!(plain.flags.is_empty());

            let mut named = parse_mount_specs(&[format!("{path}:work:ro:force:sanitize")]).unwrap();
            let named = named.pop().unwrap();
            assert_eq!(named.host, *path);
            assert_eq!(named.alias, "work");
            assert_eq!(named.flags, "ro,force,sanitize");
        }

        let file = temp.join("not a directory.txt");
        std::fs::write(&file, b"ordinary fixture").unwrap();
        for invalid in [temp.join("missing"), file] {
            let path = invalid.to_str().unwrap();
            let error = parse_mount_specs(&[format!("{path}:work:ro")])
                .err()
                .expect("missing or non-directory host must be refused");
            assert!(error.to_string().contains("not a directory"), "{error}");
        }
        assert!(parse_mount_specs(&[format!("{host}:work:extra:ro")]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn only_initial_ascii_drive_absolute_colon_is_protected() {
        assert_eq!(
            split_mount_spec(r"z:\work:alias:ro"),
            [r"z:\work", "alias", "ro"]
        );
        assert_eq!(split_mount_spec("C:/work:alias"), ["C:/work", "alias"]);
        for spec in [r"C:relative", r"\\?\C:\work", r"\\.\C:\work", "é:/work"] {
            assert_eq!(split_mount_spec(spec), spec.split(':').collect::<Vec<_>>());
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_mount_split_does_not_reserve_a_drive_colon() {
        assert_eq!(split_mount_spec("C:/work:alias"), ["C", "/work", "alias"]);
    }

    #[test]
    fn batch_with_duplicate_alias_is_rejected() {
        let specs = vec![spec("/a", "work", ""), spec("/b", "work", "")];
        let err = check_alias_collisions(&specs).unwrap_err().to_string();
        assert!(err.contains("'work' is used twice"), "{err}");
        // an empty alias (to be derived from the dir name) never collides
        let specs = vec![spec("/a", "", ""), spec("/b", "work", "")];
        check_alias_collisions(&specs).unwrap();
        let specs = vec![spec("/a", "work", ""), spec("/b", "docs", "")];
        check_alias_collisions(&specs).unwrap();
    }

    fn mount_config(root: &Path, state_dir: &Path) -> Config {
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
            allowed_mount_roots_raw: root.to_string_lossy().to_string(),
            allowed_mount_roots: vec![root.to_path_buf()],
            ip_wait_seconds: 180,
            secret_patterns: crate::config::split_patterns(crate::config::DEFAULT_SECRET_PATTERNS),
            secret_policy: crate::config::SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: false,
            state_dir: state_dir.to_path_buf(),
            oauth_raw: std::collections::BTreeMap::new(),
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn add_rejects_alias_bound_to_another_host() {
        // never std::env::temp_dir(): macOS canonicalizes it into a system zone
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir =
            crate::testutil::TempDir::new(&Path::new(&base).join("Dev"), "vmcrate-mounts-alias");
        let a = dir.join("projA");
        let b = dir.join("projB");
        let state_dir = dir.join("state");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        let cfg = mount_config(dir.path(), &state_dir);
        let state = State::new(&state_dir);
        add_mount(&cfg, &state, "vm", a.to_str().unwrap(), Some("work"), "").unwrap();
        // same host + same alias is an update, not a conflict
        add_mount(&cfg, &state, "vm", a.to_str().unwrap(), Some("work"), "ro").unwrap();
        // another host claiming the same alias is rejected
        let err = add_mount(&cfg, &state, "vm", b.to_str().unwrap(), Some("work"), "")
            .unwrap_err()
            .to_string();
        assert!(err.contains("already used by"), "{err}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_mount_add_preserves_existing_bookkeeping() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "vmcrate-mount-alias-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let host = dir.join("work");
        fs::create_dir(&host).unwrap();
        let state = State::new(&dir);
        security::require_no_unverified_stored_mounts(&state, "vm").unwrap();
        let ledger = state.mounts_file("vm");
        let before = b"fixture\twork\tro\n";
        fs::write(&ledger, before).unwrap();
        let stored = security::require_no_unverified_stored_mounts(&state, "vm").unwrap_err();
        assert_eq!(
            stored.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::Unsupported
        );
        security::require_no_unverified_stored_mounts(&state, "fresh").unwrap();
        let alias = security::require_no_unverified_stored_mounts(&state, "NUL").unwrap_err();
        assert_eq!(
            alias.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::Unsupported
        );
        let cfg = mount_config(&dir, &dir);
        let error = add_mount(
            &cfg,
            &state,
            "vm",
            host.to_str().unwrap(),
            Some("work"),
            "sanitize,force",
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::Unsupported
        );
        assert_eq!(fs::read(&ledger).unwrap(), before);
        assert_eq!(fs::read_dir(&host).unwrap().count(), 0);
        fs::remove_file(ledger).unwrap();
        fs::remove_dir(host).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
