//! Secret storage and delivery: host-side files under the state dir (0o600),
//! scp delivery into the guest, and the redaction registry.
//!
//! Security invariants: values never travel through argv (stdin or a file),
//! never appear in logs or audit lines (see `redact`), the storage directory
//! is never mountable (security::check_mount denies it), and guest copies get
//! chmod 600.

use crate::config::Config;
use crate::state::State;
use anyhow::{Context, Result, bail};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs;
use std::process::{Command, Stdio};
use std::sync::Mutex;

static REGISTRY: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Remember a secret value for redaction. Empty values are ignored.
pub fn register(value: &str) {
    if value.is_empty() {
        return;
    }
    if let Ok(mut set) = REGISTRY.lock() {
        set.insert(value.to_string());
    }
}

/// Replace every registered secret value with `***`.
pub fn redact(text: &str) -> Cow<'_, str> {
    let Ok(set) = REGISTRY.lock() else {
        return Cow::Borrowed(text);
    };
    let mut values: Vec<&String> = set.iter().collect();
    values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    let mut out: Option<String> = None;
    for value in values {
        let haystack = out.as_deref().unwrap_or(text);
        if haystack.contains(value.as_str()) {
            out = Some(haystack.replace(value.as_str(), "***"));
        }
    }
    match out {
        Some(s) => Cow::Owned(s),
        None => Cow::Borrowed(text),
    }
}

/// A secret name must be a single path-safe token: no separators, no dotfiles.
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && !key.starts_with('.')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
}

/// Store a secret on the host (0o600, atomic write) and remember the value
/// for log redaction. Returns the size in bytes.
pub fn store_bytes(state: &State, vm: &str, key: &str, value: &[u8]) -> Result<u64> {
    if !valid_key(key) {
        bail!("secret name '{key}': use letters, digits, '_', '-', '.', '@' (no path separators)");
    }
    if value.is_empty() {
        bail!("empty secret value — pipe it via stdin or use `secret setf`");
    }
    let _lock = crate::store_lock::StoreLock::secrets(state, vm)?;
    crate::fsx::write_bytes_atomic(&state.secret_file(vm, key), value, 0o600)?;
    if let Ok(s) = std::str::from_utf8(value) {
        register(s);
    }
    Ok(value.len() as u64)
}

/// Secret names and sizes — never values.
pub fn list(state: &State, vm: &str) -> Vec<(String, u64)> {
    list_checked(state, vm).unwrap_or_default()
}

/// Secret names and sizes, failing visibly if the store cannot be inspected.
pub fn list_checked(state: &State, vm: &str) -> Result<Vec<(String, u64)>> {
    let _lock = crate::store_lock::StoreLock::secrets(state, vm)?;
    let entries = match fs::read_dir(state.secrets_dir(vm)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut out: Vec<(String, u64)> = entries
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|e| e.path().is_file())
        .map(|e| -> Result<_> {
            let size = e.metadata()?.len();
            Ok((e.file_name().to_string_lossy().to_string(), size))
        })
        .collect::<Result<Vec<_>>>()?;
    out.sort();
    Ok(out)
}

/// Remove the host-side secret; false when it did not exist.
pub fn remove(state: &State, vm: &str, key: &str) -> Result<bool> {
    if !valid_key(key) {
        bail!("secret name '{key}': invalid");
    }
    let _lock = crate::store_lock::StoreLock::secrets(state, vm)?;
    let f = state.secret_file(vm, key);
    if !f.is_file() {
        return Ok(false);
    }
    fs::remove_file(&f)?;
    Ok(true)
}

/// Run one BatchMode ssh command in the guest (the key must be installed).
fn run_ssh(state: &State, vm: &str, ip: &str, user: &str, remote: &str) -> Result<()> {
    let out = Command::new("ssh")
        .args(crate::ssh::ssh_opts(state, vm))
        .args(["-o", "BatchMode=yes"])
        .arg(format!("{user}@{ip}"))
        .arg(remote)
        .output()
        .context("failed to spawn ssh")?;
    if !out.status.success() {
        bail!(
            "ssh '{remote}' failed ({}) — is the SSH key installed? Run: vmcrate keyinstall {vm}",
            out.status
        );
    }
    Ok(())
}

/// Deliver secrets into the guest: mkdir + chmod 700, scp each file, chmod 600.
/// Returns the pushed names. `only` limits the run to one secret.
pub fn push(cfg: &Config, state: &State, vm: &str, only: Option<&str>) -> Result<Vec<String>> {
    let ip = crate::api::vm_ip(cfg, vm).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{vm}' is not running or has no IP");
    }
    let user = state.conf_value(vm, "SSH_USER", "")?;
    let names: Vec<String> = match only {
        Some(k) => {
            if !valid_key(k) {
                bail!("secret name '{k}': invalid");
            }
            if !state.secret_file(vm, k).is_file() {
                bail!(
                    "secret '{k}' is not stored on the host — set it first: vmcrate secret {vm} set {k}"
                );
            }
            vec![k.to_string()]
        }
        None => list(state, vm).into_iter().map(|(n, _)| n).collect(),
    };
    if names.is_empty() {
        bail!(
            "no secrets stored for '{vm}' — set one: vmcrate secret {vm} set NAME (value on stdin)"
        );
    }
    let dir = crate::platform::guest_secrets_dir();
    run_ssh(
        state,
        vm,
        &ip,
        &user,
        &format!("mkdir -p {dir} && chmod 700 {dir}"),
    )?;
    let mut pushed = Vec::new();
    for k in &names {
        let src = state.secret_file(vm, k);
        let dest = format!("{user}@{ip}:{dir}/{k}");
        let status = Command::new("scp")
            .args(crate::ssh::ssh_opts(state, vm))
            .args(["-o", "BatchMode=yes"])
            .arg(&src)
            .arg(&dest)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("failed to spawn scp")?;
        if !status.success() {
            bail!("scp of '{k}' failed — is the SSH key installed? Run: vmcrate keyinstall {vm}");
        }
        run_ssh(state, vm, &ip, &user, &format!("chmod 600 {dir}/{k}"))?;
        let size = fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
        crate::logging::audit("secret_pushed", vm, &format!("{k} ({size} bytes)"));
        pushed.push(k.clone());
    }
    Ok(pushed)
}

/// Best-effort removal of one secret inside the guest; Ok(false) when the VM
/// is not running (nothing to clean there).
pub fn remove_in_guest(cfg: &Config, state: &State, vm: &str, key: &str) -> Result<bool> {
    if !valid_key(key) {
        bail!("secret name '{key}': invalid");
    }
    if !crate::api::vm_running(cfg, vm) {
        return Ok(false);
    }
    let ip = crate::api::vm_ip(cfg, vm).unwrap_or_default();
    let user = state.conf_value(vm, "SSH_USER", "")?;
    let dir = crate::platform::guest_secrets_dir();
    run_ssh(state, vm, &ip, &user, &format!("rm -f {dir}/{key}"))?;
    Ok(true)
}

/// Remove every delivered secret from the guest (the host copies stay).
pub fn wipe(cfg: &Config, state: &State, vm: &str) -> Result<()> {
    let ip = crate::api::vm_ip(cfg, vm).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{vm}' is not running or has no IP");
    }
    let user = state.conf_value(vm, "SSH_USER", "")?;
    run_ssh(
        state,
        vm,
        &ip,
        &user,
        &format!("rm -rf {}", crate::platform::guest_secrets_dir()),
    )?;
    crate::logging::audit("secret_wiped", vm, "all guest secrets removed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn registered_values_are_redacted_everywhere() {
        register("task1-hush-hush");
        register("second-one");
        assert_eq!(redact("plain"), "plain");
        assert_eq!(redact("token=task1-hush-hush"), "token=***");
        // every registered value is replaced, in one pass or chained
        assert_eq!(redact("task1-hush-hush and second-one"), "*** and ***");
    }

    #[test]
    fn empty_values_are_ignored() {
        register("");
        assert_eq!(redact("nothing to see"), "nothing to see");
    }

    fn test_state(tag: &str) -> crate::testutil::TempDir {
        // never std::env::temp_dir(): macOS canonicalizes it into a system zone
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        crate::testutil::TempDir::new(
            &Path::new(&base).join("Dev"),
            &format!("vmcrate-secrets-{tag}"),
        )
    }

    #[test]
    fn key_validation_rejects_paths_and_dotfiles() {
        assert!(valid_key("NPM_TOKEN"));
        assert!(valid_key("id_rsa.prod@v2"));
        assert!(!valid_key(""));
        assert!(!valid_key(".env"));
        assert!(!valid_key("../etc/passwd"));
        assert!(!valid_key("a/b"));
        assert!(!valid_key("a b"));
    }

    #[test]
    fn store_list_remove_roundtrip_with_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_state("roundtrip");
        let state = State::new(dir.path());
        store_bytes(&state, "vm", "NPM_TOKEN", b"s3cr3t-value").unwrap();
        assert_eq!(
            list(&state, "vm"),
            vec![("NPM_TOKEN".to_string(), "s3cr3t-value".len() as u64)]
        );
        let mode = fs::metadata(state.secret_file("vm", "NPM_TOKEN"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "secret files must be private");
        // the value is registered for log redaction on the spot
        assert_eq!(redact("leak: s3cr3t-value"), "leak: ***");
        assert!(remove(&state, "vm", "NPM_TOKEN").unwrap());
        assert!(!remove(&state, "vm", "NPM_TOKEN").unwrap());
        assert!(list(&state, "vm").is_empty());
    }

    #[test]
    fn store_rejects_bad_names_and_empty_values() {
        let dir = test_state("reject");
        let state = State::new(dir.path());
        assert!(store_bytes(&state, "vm", "../etc/passwd", b"x").is_err());
        assert!(store_bytes(&state, "vm", "OK", b"").is_err());
        assert!(!state.secret_file("vm", "OK").exists());
    }

    #[test]
    fn binary_secrets_store_without_utf8() {
        let dir = test_state("binary");
        let state = State::new(dir.path());
        store_bytes(&state, "vm", "cert.p12", &[0xff, 0x00, 0xfe]).unwrap();
        let stored = fs::read(state.secret_file("vm", "cert.p12")).unwrap();
        assert_eq!(stored, vec![0xff_u8, 0x00, 0xfe]);
    }
}
