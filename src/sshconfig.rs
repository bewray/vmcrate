//! Auto-update of `~/.ssh/config`: one managed block holding all sandboxes.
//!
//! The block is delimited by BEGIN/END markers and regenerated from the state
//! files on every call (VMs with a non-empty `IP` in `.conf`). Everything outside
//! the block in the user file stays untouched; writes are atomic (tmp + rename)
//! with 0o600 permissions. Errors never abort commands — callers print a warn
//! and keep going.

use crate::state::State;
#[cfg(unix)]
use anyhow::Context;
use anyhow::Result;
#[cfg(any(unix, windows, test))]
use anyhow::bail;
#[cfg(unix)]
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(any(windows, test))]
pub(crate) mod windows_preview;

#[cfg(any(unix, windows, test))]
const BEGIN_PREFIX: &str = "# BEGIN vmcrate-managed";
#[cfg(any(unix, windows, test))]
const END_PREFIX: &str = "# END vmcrate-managed";

/// Path to ~/.ssh/config.
pub fn config_path() -> PathBuf {
    crate::platform::home_dir().join(".ssh/config")
}

/// Path to <home>/.ssh/config (an explicit home — tests never mutate the environment).
#[cfg(any(unix, test))]
fn config_path_in(home: &Path) -> PathBuf {
    home.join(".ssh/config")
}

/// Rebuild the managed block from all VMs in the state dir. Returns true when
/// ~/.ssh/config was created or changed.
pub fn rebuild(state: &State) -> Result<bool> {
    #[cfg(unix)]
    let home = std::env::var("HOME").unwrap_or_default();
    #[cfg(unix)]
    let home = Path::new(&home);
    // The unsupported branch does not consult HOME or inspect the path.
    #[cfg(not(unix))]
    let home = Path::new("");
    rebuild_in(home, state)
}

#[cfg(not(unix))]
fn private_config_unsupported() -> anyhow::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "private SSH config updates are not supported on this host",
    )
    .into()
}

/// Variant with an explicit HOME directory. Do not inspect paths on unsupported hosts.
#[cfg(not(unix))]
pub fn rebuild_in(_home: &Path, _state: &State) -> Result<bool> {
    Err(private_config_unsupported())
}

/// Variant with an explicit HOME directory.
#[cfg(unix)]
pub fn rebuild_in(home: &Path, state: &State) -> Result<bool> {
    let mut names: Vec<String> = fs::read_dir(&state.dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("conf"))
        .filter_map(|e| {
            e.path()
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_string)
        })
        .collect();
    names.sort();

    let mut entries = Vec::new();
    for name in names {
        let f = state.conf_file(&name);
        let conf =
            fs::read_to_string(&f).with_context(|| format!("cannot read {}", f.display()))?;
        if let Some(entry) =
            entry_for_record(&name, &conf, &state.ssh_key(), &state.ssh_known_hosts())?
        {
            entries.push(entry);
        }
    }
    write_block(&config_path_in(home), &entries)
}

/// Select and render an entry without reading a host path.
#[cfg(any(unix, test))]
fn entry_for_record(
    name: &str,
    record: &str,
    key: &Path,
    known_hosts: &Path,
) -> Result<Option<String>> {
    let fields = crate::state::parse_conf(record);
    let Some(ip) = fields.get("IP").filter(|ip| !ip.is_empty()) else {
        return Ok(None);
    };
    let user = fields
        .get("SSH_USER")
        .map(String::as_str)
        .unwrap_or("admin");
    crate::security::check_ssh_user(user)?;
    Ok(Some(entry_text(name, ip, user, key, known_hosts)))
}

#[cfg(any(unix, test))]
fn entry_text(name: &str, ip: &str, user: &str, key: &Path, known_hosts: &Path) -> String {
    format!(
        "Host {name}\n    HostName {ip}\n    User {user}\n    IdentityFile {}\n    HostKeyAlias {name}\n    StrictHostKeyChecking accept-new\n    UserKnownHostsFile {}",
        key.display(),
        known_hosts.display(),
    )
}

#[cfg(any(unix, windows, test))]
fn block_text(entries: &[String]) -> String {
    let mut s = String::from(BEGIN_PREFIX);
    s.push_str(" — managed by vmcrate, do not edit by hand\n");
    for e in entries {
        s.push_str(e);
        s.push('\n');
    }
    s.push_str(END_PREFIX);
    s
}

/// Insert/replace/remove the block. A replacement still uses the private atomic writer.
#[cfg(unix)]
fn write_block(path: &Path, entries: &[String]) -> Result<bool> {
    let existing = if path.is_file() {
        Some(fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?)
    } else {
        None
    };

    let replacement = edit_managed_block(existing.as_deref(), entries)
        .map_err(|error| anyhow::anyhow!("{} {error}", path.display()))?;
    let Some(replacement) = replacement else {
        return Ok(false);
    };
    crate::fsx::write_atomic(path, &replacement, 0o600)?;
    Ok(true)
}

/// Return the replacement contents, or None if no write is needed.
#[cfg(any(unix, windows, test))]
fn edit_managed_block(existing: Option<&str>, entries: &[String]) -> Result<Option<String>> {
    let Some(existing) = existing else {
        return Ok((!entries.is_empty()).then(|| format!("{}\n", block_text(entries))));
    };

    let mut begin = None;
    let mut end = None;
    let mut offset = 0;
    for line in existing.split_inclusive('\n') {
        let next = offset + line.len();
        if begin.is_none() && line.starts_with(BEGIN_PREFIX) {
            let separator = if line.ends_with("\r\n") { "\r\n" } else { "\n" };
            begin = Some((offset, separator));
        }
        if end.is_none() && line.starts_with(END_PREFIX) {
            end = Some((offset, next, line.ends_with('\n')));
        }
        offset = next;
    }

    match (begin, end) {
        (Some((begin, separator)), Some((end_start, end, terminated))) if begin < end_start => {
            // Byte ranges keep user lines outside the block literally unchanged, including
            // CRLF and a missing final newline.
            let mut replacement = existing[..begin].to_owned();
            if !entries.is_empty() {
                let managed = block_text(entries);
                if separator == "\r\n" {
                    replacement.push_str(&managed.replace('\n', separator));
                } else {
                    replacement.push_str(&managed);
                }
                if terminated {
                    replacement.push_str(separator);
                }
            }
            replacement.push_str(&existing[end..]);
            Ok(Some(replacement))
        }
        (Some(_), None) | (None, Some(_)) | (Some(_), Some(_)) => {
            bail!("has an unbalanced managed block — fix the BEGIN/END markers manually")
        }
        (None, None) => {
            if entries.is_empty() {
                return Ok(None);
            }
            let mut replacement = existing.to_owned();
            if !replacement.is_empty() && !replacement.ends_with('\n') {
                replacement.push('\n');
            }
            replacement.push('\n');
            replacement.push_str(&block_text(entries));
            replacement.push('\n');
            Ok(Some(replacement))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::State;
    #[cfg(unix)]
    use std::collections::BTreeMap;
    #[cfg(not(unix))]
    use std::fs;
    use std::path::Path;

    #[cfg(unix)]
    fn tmpdir(tag: &str) -> crate::testutil::TempDir {
        crate::testutil::TempDir::new(Path::new(&std::env::temp_dir()), tag)
    }

    #[cfg(unix)]
    fn conf_with_ip(dir: &Path, name: &str, ip: &str) {
        let mut kv = BTreeMap::new();
        kv.insert("SSH_USER".to_string(), "admin".to_string());
        if !ip.is_empty() {
            kv.insert("IP".to_string(), ip.to_string());
        }
        State::new(dir).write_conf(name, &kv).unwrap();
    }

    #[test]
    fn block_lifecycle() {
        let key = Path::new("vm-key");
        let known_hosts = Path::new("vm-known-hosts");
        assert!(
            entry_for_record("off", "SSH_USER=invalid user\n", key, known_hosts)
                .unwrap()
                .is_none()
        );
        assert!(
            entry_for_record("off", "IP=\n", key, known_hosts)
                .unwrap()
                .is_none()
        );
        assert!(
            entry_for_record(
                "bad",
                "IP=192.0.2.2\nSSH_USER=invalid user",
                key,
                known_hosts
            )
            .is_err()
        );
        let first = entry_for_record("vm", "IP=192.0.2.2\n", key, known_hosts)
            .unwrap()
            .unwrap();
        assert!(first.contains("HostName 192.0.2.2\n    User admin"));
        let second = entry_for_record("vm", "IP=192.0.2.3\nSSH_USER=guest", key, known_hosts)
            .unwrap()
            .unwrap();
        assert!(second.contains("HostName 192.0.2.3\n    User guest"));

        assert_eq!(edit_managed_block(None, &[]).unwrap(), None);
        let bare = edit_managed_block(None, std::slice::from_ref(&first))
            .unwrap()
            .unwrap();
        assert!(bare.starts_with(BEGIN_PREFIX));
        assert!(bare.ends_with(&format!("{END_PREFIX}\n")));

        let user_prefix = "Host work\r\n    User operator  \r\n\r\n";
        let user_suffix = "\r\n# мой комментарий\r\nHost tail";
        let manual = format!(
            "{user_prefix}# BEGIN vmcrate-managed\r\nold\r\n# END vmcrate-managed\r\n{user_suffix}"
        );
        let updated = edit_managed_block(Some(&manual), &[second])
            .unwrap()
            .unwrap();
        assert_eq!(updated.matches(BEGIN_PREFIX).count(), 1);
        assert!(updated.starts_with(user_prefix));
        assert!(updated.ends_with(user_suffix));
        assert!(updated.contains("HostName 192.0.2.3\r\n    User guest"));
        assert_eq!(
            edit_managed_block(Some(&updated), &[]).unwrap().unwrap(),
            format!("{user_prefix}{user_suffix}")
        );
        assert_eq!(edit_managed_block(Some("Host manual"), &[]).unwrap(), None);
        for invalid in [
            BEGIN_PREFIX,
            END_PREFIX,
            "# END vmcrate-managed\n# BEGIN vmcrate-managed",
        ] {
            assert!(
                edit_managed_block(Some(invalid), &[])
                    .unwrap_err()
                    .to_string()
                    .contains("unbalanced")
            );
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn rebuilding_private_config_refuses_before_touching_home_or_state() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("bewray-ssh-config-{}-{nonce}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join(".ssh")).unwrap();
        let conf = config_path_in(&root);
        let invalid_state = root.join("state-as-file");
        let manual = b"Host manual\r\n  User operator";
        fs::write(&conf, manual).unwrap();
        fs::write(&invalid_state, b"state sentinel").unwrap();
        let state = State::new(&invalid_state);
        for result in [
            rebuild(&state),
            rebuild_in(&root, &state),
            rebuild_in(&root.join("absent"), &state),
        ] {
            assert_eq!(
                result
                    .unwrap_err()
                    .downcast_ref::<std::io::Error>()
                    .unwrap()
                    .kind(),
                std::io::ErrorKind::Unsupported
            );
        }
        assert_eq!(fs::read(&conf).unwrap(), manual);
        assert_eq!(fs::read(&invalid_state).unwrap(), b"state sentinel");
        assert!(!root.join("absent").exists());
        assert_eq!(fs::read_dir(root.join(".ssh")).unwrap().count(), 1);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
        fs::remove_file(conf).unwrap();
        fs::remove_file(invalid_state).unwrap();
        fs::remove_dir(root.join(".ssh")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rebuild_updates_a_private_file() {
        let fake_home = tmpdir("home");
        let conf_path = config_path_in(&fake_home);

        let state_root = tmpdir("state");
        let state = State::new(state_root.path());
        conf_with_ip(&state.dir, "sandbox-a", "192.168.64.2");
        conf_with_ip(&state.dir, "sandbox-b", "192.168.64.3");
        conf_with_ip(&state.dir, "sandbox-off", ""); // no IP — must not appear

        assert!(rebuild_in(&fake_home, &state).unwrap());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&conf_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let s = fs::read_to_string(&conf_path).unwrap();
        assert!(
            s.contains("Host sandbox-a\n    HostName 192.168.64.2"),
            "{s}"
        );
        assert!(s.contains("Host sandbox-b"), "{s}");
        assert!(s.contains("HostKeyAlias sandbox-a"), "{s}");
        assert!(s.contains("StrictHostKeyChecking accept-new"), "{s}");
        assert!(
            s.contains(&format!(
                "UserKnownHostsFile {}",
                state.ssh_known_hosts().display()
            )),
            "{s}"
        );
        assert!(!s.contains("StrictHostKeyChecking no"), "{s}");
        assert!(!s.contains("sandbox-off"), "{s}");
        assert_eq!(s.matches(BEGIN_PREFIX).count(), 1, "{s}");
        assert_eq!(s.matches(END_PREFIX).count(), 1, "{s}");

        // regeneration does not duplicate the block and picks up IP changes
        conf_with_ip(&state.dir, "sandbox-a", "192.168.64.9");
        rebuild_in(&fake_home, &state).unwrap();
        let s = fs::read_to_string(&conf_path).unwrap();
        assert!(s.contains("HostName 192.168.64.9"), "{s}");
        assert_eq!(s.matches(BEGIN_PREFIX).count(), 1, "{s}");

        // everything outside the block stays untouched
        fs::write(&conf_path, format!("Host myserver\n  User me\n\n{s}")).unwrap();
        conf_with_ip(&state.dir, "sandbox-a", "192.168.64.7");
        rebuild_in(&fake_home, &state).unwrap();
        let s = fs::read_to_string(&conf_path).unwrap();
        assert!(s.starts_with("Host myserver"), "{s}");
        assert!(s.contains("HostName 192.168.64.7"), "{s}");

        // removing all VMs drops the whole block
        fs::remove_file(state.conf_file("sandbox-a")).unwrap();
        fs::remove_file(state.conf_file("sandbox-b")).unwrap();
        assert!(rebuild_in(&fake_home, &state).unwrap());
        let s = fs::read_to_string(&conf_path).unwrap();
        assert!(!s.contains(BEGIN_PREFIX), "{s}");
        assert!(s.contains("Host myserver"), "{s}");

        // an unbalanced block is an error; the file stays intact
        fs::write(&conf_path, "x\n# BEGIN vmcrate-managed\ny\n").unwrap();
        conf_with_ip(&state.dir, "sandbox-a", "1.2.3.4");
        assert!(rebuild_in(&fake_home, &state).is_err());
        let s = fs::read_to_string(&conf_path).unwrap();
        assert!(s.starts_with("x\n"), "{s}");
    }
}
