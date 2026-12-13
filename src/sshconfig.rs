//! Auto-update of `~/.ssh/config`: one managed block holding all sandboxes.
//!
//! The block is delimited by BEGIN/END markers and regenerated from the state
//! files on every call (VMs with a non-empty `IP` in `.conf`). Everything outside
//! the block in the user file stays untouched; writes are atomic (tmp + rename)
//! with 0o600 permissions. Errors never abort commands — callers print a warn
//! and keep going.

use crate::state::State;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};

const BEGIN_PREFIX: &str = "# BEGIN vmcrate-managed";
const END_PREFIX: &str = "# END vmcrate-managed";

/// Path to ~/.ssh/config.
pub fn config_path() -> PathBuf {
    crate::platform::home_dir().join(".ssh/config")
}

/// Path to <home>/.ssh/config (an explicit home — tests never mutate the environment).
fn config_path_in(home: &Path) -> PathBuf {
    home.join(".ssh/config")
}

/// Rebuild the managed block from all VMs in the state dir. Returns true when
/// ~/.ssh/config was created or changed.
pub fn rebuild(state: &State) -> Result<bool> {
    let home = std::env::var("HOME").unwrap_or_default();
    rebuild_in(Path::new(&home), state)
}

/// Variant with an explicit HOME directory.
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
        let kv = crate::state::parse_conf(&conf);
        let ip = kv.get("IP").map(String::as_str).unwrap_or("");
        if ip.is_empty() {
            continue;
        }
        let user = kv.get("SSH_USER").map(String::as_str).unwrap_or("admin");
        crate::security::check_ssh_user(user)?;
        entries.push(entry_text(
            &name,
            ip,
            user,
            &state.ssh_key(),
            &state.ssh_known_hosts(),
        ));
    }
    write_block(&config_path_in(home), &entries)
}

fn entry_text(name: &str, ip: &str, user: &str, key: &Path, known_hosts: &Path) -> String {
    format!(
        "Host {name}\n    HostName {ip}\n    User {user}\n    IdentityFile {}\n    HostKeyAlias {name}\n    StrictHostKeyChecking accept-new\n    UserKnownHostsFile {}",
        key.display(),
        known_hosts.display(),
    )
}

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

/// Insert/replace/remove the block; true means the file changed.
fn write_block(path: &Path, entries: &[String]) -> Result<bool> {
    if !path.is_file() {
        if entries.is_empty() {
            return Ok(false);
        }
        return store(path, &format!("{}\n", block_text(entries)));
    }
    let existing =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;

    let lines: Vec<&str> = existing.lines().collect();
    let begin = lines.iter().position(|l| l.starts_with(BEGIN_PREFIX));
    let end = lines.iter().position(|l| l.starts_with(END_PREFIX));
    match (begin, end) {
        (Some(b), Some(e)) if b < e => {
            if entries.is_empty() {
                // no VMs left — drop the whole managed block
                let kept: Vec<String> = lines[..b]
                    .iter()
                    .chain(lines[e + 1..].iter())
                    .map(|l| l.to_string())
                    .collect();
                return store(path, &join_lines(&kept));
            }
            let mut out: Vec<String> = lines[..b].iter().map(|l| l.to_string()).collect();
            for l in block_text(entries).lines() {
                out.push(l.to_string());
            }
            out.extend(lines[e + 1..].iter().map(|l| l.to_string()));
            store(path, &join_lines(&out))
        }
        (Some(_), None) | (None, Some(_)) | (Some(_), Some(_)) => bail!(
            "{} has an unbalanced managed block — fix the BEGIN/END markers manually",
            path.display()
        ),
        (None, None) => {
            if entries.is_empty() {
                return Ok(false);
            }
            let mut out = existing;
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
            out.push_str(&block_text(entries));
            out.push('\n');
            store(path, &out)
        }
    }
}

fn join_lines(lines: &[String]) -> String {
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Thin wrapper over the shared atomic writer: the ssh config is private
/// (0o600), parent directories are created by fsx.
fn store(path: &Path, content: &str) -> Result<bool> {
    crate::fsx::write_atomic(path, content, 0o600)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::State;
    use std::collections::BTreeMap;
    use std::path::Path;

    fn tmpdir(tag: &str) -> crate::testutil::TempDir {
        crate::testutil::TempDir::new(Path::new(&std::env::temp_dir()), tag)
    }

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
        let fake_home = tmpdir("home");
        let conf_path = config_path_in(&fake_home);

        let state_root = tmpdir("state");
        let state = State::new(state_root.path());
        conf_with_ip(&state.dir, "sandbox-a", "192.168.64.2");
        conf_with_ip(&state.dir, "sandbox-b", "192.168.64.3");
        conf_with_ip(&state.dir, "sandbox-off", ""); // no IP — must not appear

        assert!(rebuild_in(&fake_home, &state).unwrap());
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
