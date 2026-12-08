//! State files under `~/.vmcrate`:
//!   `<name>.conf`    KEY=value
//!   `<name>.mounts`  host<TAB>alias[<TAB>flags]  (flags: ro, force, sanitize)
//!   `<name>.pid`     pid of the tart run process
//!   `logs/<name>.log`  tart run output

use anyhow::{Result, anyhow};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

/// One mount record from the .mounts file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub host: String,
    pub alias: String,
    pub flags: String,
}

impl Mount {
    pub fn has_flag(&self, flag: &str) -> bool {
        self.flags.split(',').any(|f| f == flag)
    }
}

pub fn parse_mounts(src: &str) -> Vec<Mount> {
    src.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let mut it = l.split('\t');
            Mount {
                host: it.next().unwrap_or("").to_string(),
                alias: it.next().unwrap_or("").to_string(),
                flags: it.next().unwrap_or("").to_string(),
            }
        })
        .collect()
}

pub fn parse_conf(src: &str) -> BTreeMap<String, String> {
    src.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.to_string()))
        .collect()
}

pub struct State {
    pub dir: PathBuf,
}

impl State {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Create the state dir and the logs dir (mkdir -p).
    pub fn ensure(&self) -> Result<()> {
        fs::create_dir_all(&self.dir)?;
        fs::create_dir_all(self.log_dir())?;
        Ok(())
    }

    pub fn conf_file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.conf"))
    }

    pub fn mounts_file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.mounts"))
    }

    pub fn pid_file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.pid"))
    }

    pub fn log_dir(&self) -> PathBuf {
        self.dir.join("logs")
    }

    pub fn log_file(&self, name: &str) -> PathBuf {
        self.log_dir().join(format!("{name}.log"))
    }

    pub fn ssh_key(&self) -> PathBuf {
        self.dir.join("id_ed25519_sandbox")
    }

    pub fn ssh_pub_key(&self) -> PathBuf {
        self.dir.join("id_ed25519_sandbox.pub")
    }

    /// Root of the sanitized mount copies: $STATE_DIR/sync.
    pub fn sync_root(&self) -> PathBuf {
        self.dir.join("sync")
    }

    /// Copy of one sanitized mount: $STATE_DIR/sync/<name>/<alias>.
    pub fn sync_dir(&self, name: &str, alias: &str) -> PathBuf {
        self.sync_root().join(name).join(alias)
    }

    /// Scratch space for materialized step scripts: $STATE_DIR/tmp.
    pub fn tmp_dir(&self) -> PathBuf {
        self.dir.join("tmp")
    }

    /// Root of the provision markers: $STATE_DIR/provisioned.
    pub fn provisioned_root(&self) -> PathBuf {
        self.dir.join("provisioned")
    }

    /// One VM's provision markers: $STATE_DIR/provisioned/<name>.
    pub fn provisioned_dir(&self, name: &str) -> PathBuf {
        self.provisioned_root().join(name)
    }

    /// The provision output log: logs/<name>.provision.log.
    pub fn provision_log(&self, name: &str) -> PathBuf {
        self.log_dir().join(format!("{name}.provision.log"))
    }

    /// Root of the secrets storage: $STATE_DIR/secrets. It sits outside
    /// ALLOWED_MOUNT_ROOTS by construction and is explicitly denied as a
    /// mount target by the security policy (fail closed).
    pub fn secrets_root(&self) -> PathBuf {
        self.dir.join("secrets")
    }

    /// One VM's secrets: $STATE_DIR/secrets/<name>.
    pub fn secrets_dir(&self, name: &str) -> PathBuf {
        self.secrets_root().join(name)
    }

    /// One secret file: $STATE_DIR/secrets/<name>/<KEY> (0o600).
    pub fn secret_file(&self, name: &str, key: &str) -> PathBuf {
        self.secrets_dir(name).join(key)
    }

    pub fn read_conf(&self, name: &str) -> Result<BTreeMap<String, String>> {
        let f = self.conf_file(name);
        if !f.is_file() {
            return Err(anyhow!(
                "VM '{name}' not found (missing {}). Create it first: vmcrate create {name}",
                f.display()
            ));
        }
        Ok(parse_conf(&fs::read_to_string(&f)?))
    }

    /// conf_value() analogue: an empty value in the file means "use the default".
    pub fn conf_value(&self, name: &str, key: &str, default: &str) -> Result<String> {
        let conf = self.read_conf(name)?;
        let v = conf.get(key).map(String::as_str).unwrap_or("");
        Ok(if v.is_empty() {
            default.to_string()
        } else {
            v.to_string()
        })
    }

    pub fn write_conf(&self, name: &str, kv: &BTreeMap<String, String>) -> Result<()> {
        let mut s = String::new();
        for (k, v) in kv {
            s.push_str(k);
            s.push('=');
            s.push_str(v);
            s.push('\n');
        }
        // .conf holds the SSH password — keep it private (0o600)
        crate::fsx::write_atomic(&self.conf_file(name), &s, 0o600)
    }

    /// Read-modify-write of a single key in `<name>.conf`.
    pub fn set_conf_key(&self, name: &str, key: &str, value: &str) -> Result<()> {
        let mut conf = self.read_conf(name)?;
        conf.insert(key.to_string(), value.to_string());
        self.write_conf(name, &conf)
    }

    /// Fail with the canonical "VM not found" error unless the VM exists.
    pub fn require_vm(&self, name: &str) -> Result<()> {
        self.read_conf(name).map(|_| ())
    }

    pub fn read_mounts(&self, name: &str) -> Vec<Mount> {
        fs::read_to_string(self.mounts_file(name))
            .map(|s| parse_mounts(&s))
            .unwrap_or_default()
    }

    /// grep -c . — the number of non-empty lines.
    pub fn mounts_count(&self, name: &str) -> usize {
        fs::read_to_string(self.mounts_file(name))
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    }

    /// Replaces the entry for this host (flags updated in place), or appends
    /// a new line when the host is not present yet.
    pub fn add_mount_entry(&self, name: &str, host: &str, alias: &str, flags: &str) -> Result<()> {
        let f = self.mounts_file(name);
        let existing = fs::read_to_string(&f).unwrap_or_default();
        let prefix = format!("{host}\t");
        let mut lines: Vec<String> = existing
            .lines()
            .filter(|l| !l.starts_with(&prefix))
            .map(str::to_string)
            .collect();
        let mut line = format!("{host}\t{alias}");
        if !flags.is_empty() {
            line.push('\t');
            line.push_str(flags);
        }
        lines.push(line);
        crate::fsx::write_atomic(&f, &join_lines(&lines), 0o600)?;
        Ok(())
    }

    /// Removes the entry for this host, or by alias (the host path may have
    /// moved away and no longer canonicalizes). false means the mount was not found.
    pub fn remove_mount_entry(&self, name: &str, host: &str) -> Result<bool> {
        let f = self.mounts_file(name);
        let existing = fs::read_to_string(&f).unwrap_or_default();
        let prefix = format!("{host}\t");
        if !existing.lines().any(|l| l.starts_with(&prefix)) {
            return Ok(false);
        }
        let kept: Vec<String> = existing
            .lines()
            .filter(|l| !l.starts_with(&prefix))
            .map(str::to_string)
            .collect();
        crate::fsx::write_atomic(&f, &join_lines(&kept), 0o600)?;
        Ok(true)
    }

    /// Remove every mount line with this alias; false means none had it.
    pub fn remove_mount_entry_by_alias(&self, name: &str, alias: &str) -> Result<bool> {
        let f = self.mounts_file(name);
        let existing = fs::read_to_string(&f).unwrap_or_default();
        let matches_alias = |l: &str| l.split('\t').nth(1) == Some(alias);
        if !existing.lines().any(matches_alias) {
            return Ok(false);
        }
        let kept: Vec<String> = existing
            .lines()
            .filter(|l| l.split('\t').nth(1) != Some(alias))
            .map(str::to_string)
            .collect();
        crate::fsx::write_atomic(&f, &join_lines(&kept), 0o600)?;
        Ok(true)
    }

    pub fn write_pid(&self, name: &str, pid: u32) -> Result<()> {
        crate::fsx::write_atomic(&self.pid_file(name), &format!("{pid}\n"), 0o600)
    }

    pub fn remove_pid(&self, name: &str) {
        let _ = fs::remove_file(self.pid_file(name));
    }
}

fn join_lines(lines: &[String]) -> String {
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> crate::testutil::TempDir {
        crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), tag)
    }

    #[test]
    fn conf_parse_and_get() {
        let m = parse_conf("OS=linux\nSSH_USER=admin\nEMPTY=\n");
        assert_eq!(m["OS"], "linux");
        assert_eq!(m["SSH_USER"], "admin");
        assert_eq!(m["EMPTY"], "");
    }

    #[test]
    fn mounts_roundtrip() {
        let mounts = parse_mounts("/host/a\tali\tro,force\n/host/b\tb2\n\n");
        assert_eq!(mounts.len(), 2);
        assert!(mounts[0].has_flag("ro") && mounts[0].has_flag("force"));
        assert_eq!(mounts[1].alias, "b2");
        assert!(mounts[1].flags.is_empty());
    }

    #[test]
    fn add_replaces_same_host() {
        let dir = tmpdir("mounts");
        let st = State::new(dir.path());
        st.add_mount_entry("vm", "/h/one", "first", "ro").unwrap();
        st.add_mount_entry("vm", "/h/two", "second", "").unwrap();
        st.add_mount_entry("vm", "/h/one", "renamed", "").unwrap(); // replaces the host line
        let mounts = st.read_mounts("vm");
        assert_eq!(mounts.len(), 2);
        assert_eq!(
            mounts[0],
            Mount {
                host: "/h/two".into(),
                alias: "second".into(),
                flags: String::new()
            }
        );
        assert_eq!(
            mounts[1],
            Mount {
                host: "/h/one".into(),
                alias: "renamed".into(),
                flags: String::new()
            }
        );
        assert_eq!(st.mounts_count("vm"), 2);
        assert!(!st.remove_mount_entry("vm", "/h/none").unwrap());
        assert!(st.remove_mount_entry("vm", "/h/one").unwrap());
        assert_eq!(st.read_mounts("vm").len(), 1);
    }

    #[test]
    fn missing_conf_message() {
        let dir = tmpdir("missing");
        let st = State::new(dir.path());
        let err = st.read_conf("nope").unwrap_err().to_string();
        assert!(err.contains("VM 'nope' not found"), "{err}");
        assert!(err.contains("vmcrate create nope"), "{err}");
    }
}
