//! State files under `~/.vmcrate`:
//!   `\<name\>.conf`    KEY=value
//!   `\<name\>.mounts`  `host\<TAB\>alias\<TAB\>flags`  (flags: ro, force, sanitize)
//!   `\<name\>.pid`     pid of the tart run process
//!   `logs/\<name\>.log`  tart run output

use anyhow::{Result, anyhow};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

/// One mount record from the .mounts file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// Guest-side path the mount is exposed at (the `.mounts` alias column).
    pub host: String,
    /// Host-side source directory (the `.mounts` host column).
    pub alias: String,
    /// Comma-separated mount flags: `ro`, `force`, `sanitize`.
    pub flags: String,
}

impl Mount {
    /// Whether `flag` is among this mount's comma-separated flags.
    pub fn has_flag(&self, flag: &str) -> bool {
        self.flags.split(',').any(|f| f == flag)
    }
}

/// Parse a `.mounts` file body: one `host\<TAB\>alias\[\<TAB\>flags\]` record per non-empty line.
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

/// Parse a `.conf` body: `KEY=value` lines, trimmed, order-preserving.
pub fn parse_conf(src: &str) -> BTreeMap<String, String> {
    src.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.to_string()))
        .collect()
}

/// The per-VM state root: confs, markers, pid/pid-adjacent files, logs,
/// oauth roots and operation locks all live under [`State::dir`].
pub struct State {
    /// The state directory every accessor joins onto (0700 on unix).
    pub dir: PathBuf,
    /// The global VM name prefix (VM_NAME_PREFIX, e.g. `sandbox-`). Empty for
    /// direct constructions and unit tests; `Ctx::from_env` wires the
    /// configured prefix in so the "not found" error can quote the name the
    /// user actually typed.
    pub name_prefix: String,
}

impl State {
    /// A bare state root without the global VM name prefix.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            name_prefix: String::new(),
        }
    }

    /// Prefix-aware constructor: the "VM not found" hint suggests the SHORT
    /// name (`vmcrate create agent`), not the prefixed one.
    pub fn with_prefix(dir: impl Into<PathBuf>, name_prefix: &str) -> Self {
        Self {
            dir: dir.into(),
            name_prefix: name_prefix.to_string(),
        }
    }

    /// Create the state dir and the logs dir (mkdir -p).
    ///
    /// The 0700 guarantee is the foundation for every private file vmcrate
    /// stores below this directory, so non-Unix hosts fail closed instead of
    /// silently creating a world-readable state tree (fsx::windows pattern).
    #[cfg(unix)]
    pub fn ensure(&self) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.log_dir())?;
        Ok(())
    }

    #[cfg(not(unix))]
    /// Windows fail-closed stub: the state root requires unix permission bits.
    pub fn ensure(&self) -> Result<()> {
        Err(anyhow!(
            "the vmcrate state directory requires Unix permission bits (0700); \
             Windows hosts are not supported yet"
        ))
    }

    /// `\<name\>.conf`: the VM's persisted settings (0600; holds the SSH password).
    pub fn conf_file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.conf"))
    }

    /// `\<name\>.mounts`: one `host\<TAB\>alias\[\<TAB\>flags\]` record per line.
    pub fn mounts_file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.mounts"))
    }

    /// `\<name\>.pid`: the detached run's host PID, written on start.
    pub fn pid_file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.pid"))
    }

    /// `logs/`: per-VM run logs and the audit trail.
    pub fn log_dir(&self) -> PathBuf {
        self.dir.join("logs")
    }

    /// Directory for persistent advisory operation-lock files.
    pub fn operation_lock_dir(&self) -> PathBuf {
        self.dir.join("locks")
    }

    /// `logs/\<name\>.log`: the VM's latest detached-run log.
    pub fn log_file(&self, name: &str) -> PathBuf {
        self.log_dir().join(format!("{name}.log"))
    }

    /// The sandbox SSH private key (`id_ed25519_sandbox`, 0600).
    pub fn ssh_key(&self) -> PathBuf {
        self.dir.join("id_ed25519_sandbox")
    }

    /// The sandbox SSH public key matching [`State::ssh_key`].
    pub fn ssh_pub_key(&self) -> PathBuf {
        self.dir.join("id_ed25519_sandbox.pub")
    }

    /// Host keys learned for vmcrate guests. `HostKeyAlias` scopes each entry
    /// by VM name so DHCP address reuse cannot transfer trust between VMs.
    pub fn ssh_known_hosts(&self) -> PathBuf {
        self.dir.join("ssh_known_hosts")
    }

    /// Root of the sanitized mount copies: $STATE_DIR/sync.
    pub fn sync_root(&self) -> PathBuf {
        self.dir.join("sync")
    }

    /// Copy of one sanitized mount: $STATE_DIR/sync/\<name\>/\<alias\>.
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

    /// One VM's provision markers: $STATE_DIR/provisioned/\<name\>.
    pub fn provisioned_dir(&self, name: &str) -> PathBuf {
        self.provisioned_root().join(name)
    }

    /// The provision output log: logs/\<name\>.provision.log.
    pub fn provision_log(&self, name: &str) -> PathBuf {
        self.log_dir().join(format!("{name}.provision.log"))
    }

    /// Root of the secrets storage: $STATE_DIR/secrets. It sits outside
    /// ALLOWED_MOUNT_ROOTS by construction and is explicitly denied as a
    /// mount target by the security policy (fail closed).
    pub fn secrets_root(&self) -> PathBuf {
        self.dir.join("secrets")
    }

    /// One VM's secrets: $STATE_DIR/secrets/\<name\>.
    pub fn secrets_dir(&self, name: &str) -> PathBuf {
        self.secrets_root().join(name)
    }

    /// One secret file: $STATE_DIR/secrets/\<name\>/\<KEY\> (0o600).
    pub fn secret_file(&self, name: &str, key: &str) -> PathBuf {
        self.secrets_dir(name).join(key)
    }

    /// Root of the OAuth token store: $STATE_DIR/oauth. Host-only by design:
    /// refresh tokens never leave this directory, and the mount policy denies
    /// it exactly like the secrets storage.
    pub fn oauth_root(&self) -> PathBuf {
        self.dir.join("oauth")
    }

    /// One VM's OAuth authorizations: $STATE_DIR/oauth/\<name\>.
    pub fn oauth_dir(&self, name: &str) -> PathBuf {
        self.oauth_root().join(name)
    }

    /// One provider's token file: $STATE_DIR/oauth/\<name\>/\<provider\>.json (0600).
    /// One provider's token file: `oauth/\<name\>/\<provider\>.json` (0600).
    pub fn oauth_file(&self, name: &str, provider: &str) -> PathBuf {
        self.oauth_dir(name).join(format!("{provider}.json"))
    }

    /// Read and parse `\<name\>.conf`; fails with the canonical not-found error.
    pub fn read_conf(&self, name: &str) -> Result<BTreeMap<String, String>> {
        let f = self.conf_file(name);
        if !f.is_file() {
            return Err(self.not_found_error(name));
        }
        Ok(parse_conf(&fs::read_to_string(&f)?))
    }

    /// The canonical "VM not found" error. The suggested create command always
    /// carries the name as the user would type it: with a configured prefix
    /// (`sandbox-`) the short name is what works in every command, so the hint
    /// spells that out instead of telling the user to create `sandbox-agent`.
    pub fn not_found_error(&self, name: &str) -> anyhow::Error {
        let f = self.conf_file(name);
        let path = f.display();
        if !self.name_prefix.is_empty()
            && let Some(short) = name.strip_prefix(&self.name_prefix)
        {
            anyhow!(
                "VM '{name}' not found (missing {path}). Create it first: \
                 vmcrate create {short} — the '{prefix}' prefix is added to short \
                 names automatically (VM_NAME_PREFIX)",
                path = path,
                prefix = self.name_prefix
            )
        } else {
            anyhow!(
                "VM '{name}' not found (missing {path}). Create it first: vmcrate create {name}",
                path = path
            )
        }
    }

    /// VMs whose BASE_IMAGE is exactly `image` — `rm` uses this to warn when a
    /// clone source (a built image, a manual base VM) is about to be removed.
    /// Every tart clone is an independent copy-on-write copy, so existing
    /// clones keep working; only NEW clones would need the image back.
    pub fn image_dependents(&self, image: &str) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return out;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "conf")
                && let Ok(src) = fs::read_to_string(&p)
                && parse_conf(&src).get("BASE_IMAGE").map(String::as_str) == Some(image)
                && let Some(stem) = p.file_stem()
            {
                out.push(stem.to_string_lossy().to_string());
            }
        }
        out.sort();
        out
    }

    /// conf_value() analogue: an empty value in the file means "use the default".
    pub fn conf_value(&self, name: &str, key: &str, default: &str) -> Result<String> {
        let conf = self.read_conf(name)?;
        let v = conf.get(key).map(String::as_str).unwrap_or("");
        let value = if v.is_empty() {
            default.to_string()
        } else {
            v.to_string()
        };
        // Stale or hand-edited metadata must never reach an ssh/scp target.
        if key == "SSH_USER" {
            crate::security::check_ssh_user(&value)?;
        }
        Ok(value)
    }

    /// Rewrite `\<name\>.conf` atomically (0600) from the given key/value map.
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

    /// Read-modify-write of a single key in `\<name\>.conf`.
    pub fn set_conf_key(&self, name: &str, key: &str, value: &str) -> Result<()> {
        let mut conf = self.read_conf(name)?;
        conf.insert(key.to_string(), value.to_string());
        self.write_conf(name, &conf)
    }

    /// Fail with the canonical "VM not found" error unless the VM exists.
    pub fn require_vm(&self, name: &str) -> Result<()> {
        self.read_conf(name).map(|_| ())
    }

    /// Parse `\<name\>.mounts`; a missing file yields an empty list.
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

    /// Remove any old entry for this host and append one replacement.
    pub fn add_mount_entry(&self, name: &str, host: &str, alias: &str, flags: &str) -> Result<()> {
        let f = self.mounts_file(name);
        let existing = fs::read_to_string(&f).unwrap_or_default();
        crate::fsx::write_atomic(&f, &upsert_mount_line(&existing, host, alias, flags), 0o600)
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

    /// Write the detached run's host PID into `\<name\>.pid` (0600).
    pub fn write_pid(&self, name: &str, pid: u32) -> Result<()> {
        crate::fsx::write_atomic(&self.pid_file(name), &format!("{pid}\n"), 0o600)
    }

    /// Delete `\<name\>.pid` when it exists; a missing file is not an error.
    pub fn remove_pid(&self, name: &str) {
        let _ = fs::remove_file(self.pid_file(name));
    }
}

/// Mount-record update policy only; writing the result stays behind fsx.
fn upsert_mount_line(existing: &str, host: &str, alias: &str, flags: &str) -> String {
    let prefix = format!("{host}\t");
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|line| !line.starts_with(&prefix))
        .map(str::to_string)
        .collect();
    let mut line = format!("{host}\t{alias}");
    if !flags.is_empty() {
        line.push('\t');
        line.push_str(flags);
    }
    lines.push(line);
    join_lines(&lines)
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
        let dir = crate::testutil::TempDir::new_exclusive(&std::env::temp_dir(), "mount-policy");
        let st = State::new(dir.path());
        let first = upsert_mount_line("", "/h/one", "first", "ro");
        let second = upsert_mount_line(&first, "/h/two", "second", "");
        let replacement = upsert_mount_line(&second, "/h/one", "renamed", "");
        fs::write(st.mounts_file("vm"), replacement).unwrap();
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
    }

    #[cfg(unix)]
    #[test]
    fn mount_entry_writes_and_removes_with_unix_atomic_storage() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::testutil::TempDir::new_exclusive(&std::env::temp_dir(), "mount-write");
        let st = State::new(dir.path());
        st.add_mount_entry("vm", "/h/one", "first", "ro").unwrap();
        st.add_mount_entry("vm", "/h/two", "second", "").unwrap();
        st.add_mount_entry("vm", "/h/one", "renamed", "").unwrap();
        assert_eq!(
            fs::read_to_string(st.mounts_file("vm")).unwrap(),
            "/h/two\tsecond\n/h/one\trenamed\n"
        );
        assert_eq!(
            fs::metadata(st.mounts_file("vm"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(!st.remove_mount_entry("vm", "/h/none").unwrap());
        assert!(st.remove_mount_entry("vm", "/h/one").unwrap());
        assert_eq!(st.read_mounts("vm").len(), 1);
    }

    #[cfg(not(unix))]
    #[test]
    fn unsupported_state_writes_leave_seeded_mounts_and_conf_unchanged() {
        let dir = crate::testutil::TempDir::new_exclusive(&std::env::temp_dir(), "state-refusal");
        let st = State::new(dir.path());
        let mounts = st.mounts_file("vm");
        let conf = st.conf_file("vm");
        let old_mounts = b"/h/one\tfirst\tro\n";
        let old_conf = b"BASE_IMAGE=fixture\n";
        fs::write(&mounts, old_mounts).unwrap();
        fs::write(&conf, old_conf).unwrap();
        let changes = BTreeMap::from([("BASE_IMAGE".into(), "other-fixture".into())]);
        for error in [
            st.add_mount_entry("vm", "/h/one", "renamed", "")
                .unwrap_err(),
            st.write_conf("vm", &changes).unwrap_err(),
        ] {
            assert_eq!(
                error
                    .root_cause()
                    .downcast_ref::<std::io::Error>()
                    .unwrap()
                    .kind(),
                std::io::ErrorKind::Unsupported
            );
        }
        assert_eq!(fs::read(mounts).unwrap(), old_mounts);
        assert_eq!(fs::read(conf).unwrap(), old_conf);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn missing_conf_message() {
        let dir = tmpdir("missing");
        let st = State::new(dir.path());
        let err = st.read_conf("nope").unwrap_err().to_string();
        assert!(err.contains("VM 'nope' not found"), "{err}");
        assert!(err.contains("vmcrate create nope"), "{err}");
    }

    #[test]
    fn missing_conf_message_speaks_the_typed_short_name() {
        // `vmcrate start agent` must suggest `vmcrate create agent` — not the
        // prefixed `sandbox-agent` the user never typed; a name outside the
        // global prefix (compose projects) keeps the plain form
        let dir = tmpdir("missing-prefixed");
        let st = State::with_prefix(dir.path(), "sandbox-");
        let err = st.read_conf("sandbox-agent").unwrap_err().to_string();
        assert!(err.contains("VM 'sandbox-agent' not found"), "{err}");
        assert!(err.contains("vmcrate create agent"), "{err}");
        assert!(err.contains("'sandbox-' prefix"), "{err}");
        let err = st.read_conf("myproj-web").unwrap_err().to_string();
        assert!(err.contains("vmcrate create myproj-web"), "{err}");
    }

    #[test]
    fn image_dependents_lists_clones_of_an_image() {
        let dir = crate::testutil::TempDir::new_exclusive(&std::env::temp_dir(), "dependents");
        let st = State::new(dir.path());
        fs::write(st.conf_file("clone-b"), "BASE_IMAGE=base-img\n").unwrap();
        fs::write(st.conf_file("clone-a"), "BASE_IMAGE=base-img\n").unwrap();
        fs::write(st.conf_file("unrelated"), "BASE_IMAGE=base-img-other\n").unwrap();
        fs::write(dir.join("ignore.txt"), "BASE_IMAGE=base-img\n").unwrap();
        // sorted, and only exact BASE_IMAGE matches count
        assert_eq!(st.image_dependents("base-img"), vec!["clone-a", "clone-b"]);
        assert!(st.image_dependents("nope").is_empty());
    }
}
