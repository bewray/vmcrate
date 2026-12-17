//! Host-side secret resolution for policy-bound provider credentials and the
//! ephemeral per-run token. Resolved values never enter a guest: they are
//! selected by host policy (never by guest-supplied references), registered
//! for log redaction (`crate::secrets::register`), and overwritten in memory
//! when dropped. References are opaque strings such as `env:FOO`,
//! `file:/private/path`, or `keychain:service/item`.

use anyhow::{Context, Result, bail};
use std::fmt;
use std::fs;
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Schemes the default registry recognizes; anything else fails closed at
/// parse time so a typo can never resolve to an unintended provider.
const SUPPORTED_SCHEMES: [&str; 3] = ["env", "file", "keychain"];

/// An opaque, validated secret reference (`scheme:value`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRef {
    scheme: String,
    value: String,
}

impl SecretRef {
    /// Parse and validate `scheme:value`. The value must be non-empty; the
    /// scheme must be one of [`SUPPORTED_SCHEMES`].
    pub fn parse(raw: &str) -> Result<Self> {
        let Some((scheme, value)) = raw.split_once(':') else {
            bail!(
                "secret reference '{raw}' must be '<scheme>:<value>' with scheme \
                 env, file, or keychain"
            );
        };
        if !SUPPORTED_SCHEMES.contains(&scheme) {
            bail!(
                "secret reference '{raw}' uses unsupported scheme '{scheme}' \
                 (supported: env, file, keychain)"
            );
        }
        if value.is_empty() || raw.len() > 1024 {
            bail!("secret reference '{raw}' has an empty or oversized value");
        }
        Ok(Self {
            scheme: scheme.to_owned(),
            value: value.to_owned(),
        })
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Provider-specific remainder (variable name, absolute path, keychain id).
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// A resolved secret held in memory and overwritten on drop. `Debug`/`Display`
/// never render the value; exposure happens only through [`expose`](Self::expose).
pub struct SecretValue {
    bytes: Vec<u8>,
}

impl SecretValue {
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty() {
            bail!("secret value is empty");
        }
        if bytes.len() > 64 * 1024 {
            bail!("secret value exceeds the 64 KiB limit");
        }
        Ok(Self { bytes })
    }

    /// Borrow the secret bytes. Keep the borrow short; the bytes are wiped on
    /// drop and cannot be recovered.
    pub fn expose(&self) -> &[u8] {
        &self.bytes
    }

    /// The value as UTF-8 when it is text; binary secrets return `None`
    /// rather than being lossily exposed.
    pub fn as_utf8(&self) -> Option<&str> {
        std::str::from_utf8(&self.bytes).ok()
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        // SAFETY: volatile stores keep the optimizer from eliding the
        // overwrite of the dropped secret buffer; the pointer targets a live,
        // owned mutable slice and is never read afterwards.
        for byte in self.bytes.iter_mut() {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        self.bytes.clear();
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue(***)")
    }
}

/// One source of secrets. Implementations re-read their backing store on
/// every [`resolve`](SecretProvider::resolve) call so credential rotation
/// takes effect on the next request without a restart (the same pattern as
/// `ProviderStore::load_for_request`).
pub trait SecretProvider: Send + Sync {
    /// The reference scheme this provider handles (e.g. `"env"`).
    fn scheme(&self) -> &'static str;
    /// Resolve a reference of this provider's scheme into wiped-on-drop bytes.
    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretValue>;
}

/// `env:NAME` — reads the current process environment at resolve time.
pub struct EnvSecretProvider;

impl SecretProvider for EnvSecretProvider {
    fn scheme(&self) -> &'static str {
        "env"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretValue> {
        if secret_ref.scheme() != self.scheme() {
            bail!(
                "env secret provider refuses reference scheme '{}'",
                secret_ref.scheme()
            );
        }
        let name = secret_ref.value();
        let valid = !name.is_empty()
            && name.len() <= 256
            && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            bail!("env secret reference must name a plain environment variable");
        }
        let value = std::env::var(name).map_err(|_| {
            anyhow::anyhow!("env secret '{name}' is not set in the host environment")
        })?;
        if value.is_empty() {
            bail!("env secret '{name}' is set to an empty value");
        }
        let resolved = SecretValue::new(value.into_bytes())?;
        if let Some(text) = resolved.as_utf8() {
            crate::secrets::register(text);
        }
        Ok(resolved)
    }
}

/// `file:/absolute/path` — reads the file at resolve time (rotation without
/// restart) and refuses anything but an owner-only regular file.
pub struct FileSecretProvider;

impl SecretProvider for FileSecretProvider {
    fn scheme(&self) -> &'static str {
        "file"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretValue> {
        if secret_ref.scheme() != self.scheme() {
            bail!(
                "file secret provider refuses reference scheme '{}'",
                secret_ref.scheme()
            );
        }
        resolve_file_secret(secret_ref.value())
    }
}

#[cfg(unix)]
fn resolve_file_secret(reference: &str) -> Result<SecretValue> {
    let path = PathBuf::from(reference);
    if !path.is_absolute() {
        bail!("file secret reference must use an absolute path");
    }
    // Symlinks are refused: a rename must never silently retarget a
    // policy-pinned secret onto another file.
    let metadata = fs::symlink_metadata(&path)
        .with_context(|| format!("cannot inspect secret file {}", path.display()))?;
    if !metadata.is_file() {
        bail!("secret file {} is not a regular file", path.display());
    }
    check_private_file_mode(&metadata, &path)?;
    let mut bytes = Vec::new();
    fs::File::open(&path)
        .and_then(|mut file| file.read_to_end(&mut bytes))
        .with_context(|| format!("cannot read secret file {}", path.display()))?;
    let resolved = decode_private_file_bytes(bytes)?;
    if let Some(text) = resolved.as_utf8() {
        crate::secrets::register(text);
    }
    Ok(resolved)
}

#[cfg(not(unix))]
fn resolve_file_secret(_reference: &str) -> Result<SecretValue> {
    // Refuse the scheme before interpreting the path or consulting filesystem
    // metadata: this target lacks a verified private-file reader.
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "file secret references require verified private file access, unavailable on this host",
    )
    .into())
}

// Byte decoding is not proof of file privacy. The caller must establish
// the platform's read admission before reading or decoding backing bytes.
#[cfg(any(unix, test))]
fn decode_private_file_bytes(mut bytes: Vec<u8>) -> Result<SecretValue> {
    // A single trailing newline from an editor is stripped; any other
    // interior whitespace stays part of the value.
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.contains(&0) {
        bail!("secret file contains NUL bytes");
    }
    SecretValue::new(bytes)
}

/// Owner-only POSIX mode check for secret files (exactly the
/// `mode & 0o077 == 0` house rule, plus owner readability). On Windows there
/// are no POSIX bits to check; the provider fails closed instead of faking a
/// mode (house pattern of `fsx::windows` and `secrets`).
#[cfg(unix)]
fn check_private_file_mode(metadata: &fs::Metadata, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = metadata.permissions().mode();
    if mode & 0o077 != 0 || mode & 0o400 == 0 {
        bail!(
            "secret file {} must be owner-only and owner-readable (found mode {:o})",
            path.display(),
            mode & 0o777
        );
    }
    Ok(())
}

/// `keychain:<service>:<account>` — queries the current macOS Keychain.
pub struct KeychainSecretProvider;

impl SecretProvider for KeychainSecretProvider {
    fn scheme(&self) -> &'static str {
        "keychain"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretValue> {
        resolve_keychain(secret_ref, current_host_is_macos(), "/usr/bin/security")
    }
}

#[cfg(not(test))]
fn current_host_is_macos() -> bool {
    crate::platform::detect_host() == crate::platform::HostOs::Macos
}

// Unit-test compilation also includes this low-level file directly from
// integration harnesses that intentionally provide only the seam contract.
#[cfg(test)]
fn current_host_is_macos() -> bool {
    cfg!(target_os = "macos")
}

fn parse_keychain_ref(value: &str) -> Result<(&str, &str)> {
    if value
        .chars()
        .any(|c| c.is_control() || c == '\'' || c == '"')
    {
        bail!("keychain reference contains a quote or control character");
    }
    let Some((service, account)) = value.split_once(':') else {
        bail!("keychain reference must be 'keychain:<service>:<account>'");
    };
    let valid = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if !valid(service) || !valid(account) || account.contains(':') {
        bail!("keychain service and account must use only letters, digits, '.', '_' or '-'");
    }
    Ok((service, account))
}

pub(crate) fn resolve_keychain(
    secret_ref: &SecretRef,
    is_macos: bool,
    security_bin: &str,
) -> Result<SecretValue> {
    if secret_ref.scheme() != "keychain" {
        bail!(
            "keychain secret provider refuses reference scheme '{}'",
            secret_ref.scheme()
        );
    }
    let (service, account) = parse_keychain_ref(secret_ref.value())?;
    if !is_macos {
        bail!("keychain: refs require macOS");
    }
    let output = run_security_bounded(security_bin, service, account)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.to_ascii_lowercase().contains("could not be found")
            || stderr.to_ascii_lowercase().contains("item not found")
            || stderr.to_ascii_lowercase().contains("does not exist")
        {
            bail!("secret not found in keychain");
        }
        bail!(
            "security find-generic-password failed: {}",
            bounded_tail(&stderr, 512)
        );
    }
    let mut bytes = output.stdout;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    let resolved = SecretValue::new(bytes)?;
    if let Some(text) = resolved.as_utf8() {
        crate::secrets::register(text);
    }
    Ok(resolved)
}

const SECURITY_TIMEOUT: Duration = Duration::from_secs(10);
const SECURITY_OUTPUT_LIMIT: u64 = 64 * 1024;

/// Captures into private files to avoid pipe deadlocks while polling the child.
fn run_security_bounded(bin: &str, service: &str, account: &str) -> Result<std::process::Output> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static ID: AtomicU64 = AtomicU64::new(0);
    let id = ID.fetch_add(1, Ordering::Relaxed);
    let prefix = std::env::temp_dir().join(format!("vmcrate-keychain-{}-{id}", std::process::id()));
    let out_path = prefix.with_extension("out");
    let err_path = prefix.with_extension("err");
    let out = private_output_file(&out_path)?;
    let err = private_output_file(&err_path)?;
    let _cleanup = OutputCleanup(out_path.clone(), err_path.clone());
    let mut child = Command::new(bin)
        .args(["find-generic-password", "-w", "-s", service, "-a", account])
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .context("failed to spawn macOS security command")?;
    let deadline = Instant::now() + SECURITY_TIMEOUT;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .context("cannot wait for security command")?
        {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("security find-generic-password timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let stdout = read_limited(&out_path)?;
    let stderr = read_limited(&err_path)?;
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn private_output_file(path: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .context("cannot create private security output")
}

fn read_limited(path: &Path) -> Result<Vec<u8>> {
    let size = fs::metadata(path)?.len();
    if size > SECURITY_OUTPUT_LIMIT {
        bail!("security command output exceeded 64 KiB");
    }
    fs::read(path).context("cannot read security command output")
}

fn bounded_tail(text: &str, max: usize) -> String {
    let tail = text.trim();
    let start = tail
        .char_indices()
        .rev()
        .find(|(i, _)| tail.len() - i <= max)
        .map(|(i, _)| i)
        .unwrap_or(0);
    tail[start..].to_string()
}

struct OutputCleanup(PathBuf, PathBuf);
impl Drop for OutputCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(&self.1);
    }
}

/// Registry chaining the built-in providers. `default()` recognizes `env:`,
/// `file:`, and `keychain:` (the latter fails closed); unknown schemes are
/// refused, never silently remapped.
#[derive(Clone)]
pub struct SecretProviders {
    providers: Vec<Arc<dyn SecretProvider>>,
}

impl Default for SecretProviders {
    fn default() -> Self {
        Self {
            providers: vec![
                Arc::new(EnvSecretProvider),
                Arc::new(FileSecretProvider),
                Arc::new(KeychainSecretProvider),
            ],
        }
    }
}

impl SecretProviders {
    /// Dispatch to the provider owning the reference's scheme. Resolution is
    /// per call, so a changed backing value is picked up on the next request.
    pub fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretValue> {
        match self
            .providers
            .iter()
            .find(|p| p.scheme() == secret_ref.scheme())
        {
            Some(provider) => provider.resolve(secret_ref),
            None => bail!(
                "no secret provider for scheme '{}' (supported: {})",
                secret_ref.scheme(),
                SUPPORTED_SCHEMES.join(", ")
            ),
        }
    }
}

// RunToken's only constructor call site is the runtime worker's `serve`,
// which is the fail-closed `#[cfg(unix)]` worker (Windows hosts refuse the
// worker entirely), so this surface is intentionally unused there.
#[allow(dead_code)]
fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before Unix epoch")?
        .as_secs())
}

/// Ephemeral 256-bit bearer token for one isolated agent run, bound to its
/// `run_id` and expiring with the run's wall-clock budget. The runtime worker
/// mints it host-side using the shared OS entropy source. It reaches the guest
/// only as the `VMCRATE_RUN_TOKEN` environment value of the
/// agent launch command — never in confs, journals, or logs. The value is
/// registered for redaction at mint time and overwritten on drop.
#[allow(dead_code)] // minted only by the unix-gated runtime worker (`serve`)
pub struct RunToken {
    run_id: String,
    value: String,
    expires_unix: u64,
}

#[allow(dead_code)]
impl RunToken {
    /// Mint a token for `run_id` (32 lowercase hex characters) expiring after
    /// `wall_clock_timeout_secs` (the C3 run budget; validated positive here,
    /// enforced by the runtime loop later).
    pub fn mint(run_id: &str, wall_clock_timeout_secs: u64) -> Result<Self> {
        validate_run_id(run_id)?;
        if wall_clock_timeout_secs == 0 {
            bail!("run wall-clock budget must be a positive number of seconds");
        }
        let mut bytes = [0u8; 32];
        crate::os_entropy::fill(&mut bytes)?;
        let value = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        crate::secrets::register(&value);
        Ok(Self {
            run_id: run_id.to_owned(),
            expires_unix: unix_now()?
                .checked_add(wall_clock_timeout_secs)
                .ok_or_else(|| anyhow::anyhow!("run token expiry overflow"))?,
            value,
        })
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// The hex token. Only the agent launch command may embed it.
    pub fn as_str(&self) -> &str {
        &self.value
    }

    pub fn expires_unix(&self) -> u64 {
        self.expires_unix
    }
}

impl Drop for RunToken {
    fn drop(&mut self) {
        // SAFETY: volatile stores keep the optimizer from eliding the
        // overwrite of the dropped token; the buffer is owned and never read
        // afterwards.
        let bytes = unsafe { self.value.as_mut_vec() };
        for byte in bytes.iter_mut() {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        self.value.clear();
    }
}

impl fmt::Debug for RunToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RunToken(***)")
    }
}

#[allow(dead_code)] // called only from RunToken::mint (unix-gated worker)
fn validate_run_id(run_id: &str) -> Result<()> {
    if run_id.len() != 32 || !run_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("run token requires a 32-character hexadecimal run ID");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    thread_local! {
        static ENV_DEPTH: Cell<u32> = const { Cell::new(0) };
    }

    struct EnvRestore(Vec<(String, Option<String>)>);

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (key, saved) in &self.0 {
                // SAFETY: same ENV_LOCK critical section that set them.
                unsafe {
                    match saved {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    fn with_env<T>(vars: &[(&str, String)], f: impl FnOnce() -> T) -> T {
        let depth = ENV_DEPTH.get();
        let _guard = (depth == 0).then(|| ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner()));
        // SAFETY: all threads that touch these variables are serialized by
        // ENV_LOCK; nothing else reads them concurrently.
        let saved: Vec<(String, Option<String>)> = vars
            .iter()
            .map(|(key, _)| (key.to_string(), std::env::var(key).ok()))
            .collect();
        for (key, value) in vars {
            // SAFETY: same ENV_LOCK critical section.
            unsafe { std::env::set_var(key, value) };
        }
        ENV_DEPTH.set(depth + 1);
        let restore = EnvRestore(saved);
        let out = f();
        drop(restore);
        ENV_DEPTH.set(depth);
        out
    }

    #[cfg(unix)]
    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vmcrate-secret-provider-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn refs_parse_schemes_and_reject_unknown_or_empty() {
        assert_eq!(
            SecretRef::parse("env:OPENAI_KEY").unwrap().value(),
            "OPENAI_KEY"
        );
        assert_eq!(
            SecretRef::parse("file:/etc/secrets/k").unwrap().scheme(),
            "file"
        );
        assert_eq!(
            SecretRef::parse("keychain:svc/item").unwrap().scheme(),
            "keychain"
        );
        for bad in [
            "",
            "openai-key",
            "vault:foo",
            "env:",
            "file:",
            ":value",
            "ENV:x",
        ] {
            assert!(SecretRef::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn env_provider_resolves_per_call_and_refuses_bad_names() {
        let registry = SecretProviders::default();
        with_env(&[("VMCRATE_TEST_C1_SECRET", "first-value".into())], || {
            let value = registry
                .resolve(&SecretRef::parse("env:VMCRATE_TEST_C1_SECRET").unwrap())
                .unwrap();
            assert_eq!(value.as_utf8().unwrap(), "first-value");
            // the resolved value is registered for log redaction
            assert_eq!(crate::secrets::redact("leak: first-value"), "leak: ***");
            // rotation without restart: a changed value is picked up next call
            with_env(
                &[("VMCRATE_TEST_C1_SECRET", "rotated-value".into())],
                || {
                    let value = registry
                        .resolve(&SecretRef::parse("env:VMCRATE_TEST_C1_SECRET").unwrap())
                        .unwrap();
                    assert_eq!(value.as_utf8().unwrap(), "rotated-value");
                },
            );
        });
        assert!(
            registry
                .resolve(&SecretRef::parse("env:VMCRATE_TEST_C1_UNSET").unwrap())
                .is_err()
        );
        assert!(
            registry
                .resolve(&SecretRef::parse("env:VMCRATE_TEST_C1_SECRET/x").unwrap())
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_provider_rotates_on_next_resolve() {
        let dir = temp_dir("rotate");
        let path = dir.join("token.file");
        fs::write(&path, b"secret-v1\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let registry = SecretProviders::default();
        let value = registry
            .resolve(
                &SecretRef::parse(path.to_str().map(|p| format!("file:{p}")).unwrap().as_str())
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(value.as_utf8().unwrap(), "secret-v1");
        assert_eq!(crate::secrets::redact("tok=secret-v1"), "tok=***");
        // (c) rotation: the provider re-reads the file per resolve call.
        fs::write(&path, b"secret-v2").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let value = registry
            .resolve(
                &SecretRef::parse(path.to_str().map(|p| format!("file:{p}")).unwrap().as_str())
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(value.as_utf8().unwrap(), "secret-v2");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn private_file_bytes_decode_without_filesystem_claims() {
        let value = decode_private_file_bytes(b" keep \n\n".to_vec()).unwrap();
        assert_eq!(value.as_utf8(), Some(" keep \n"));
        assert_eq!(format!("{value:?}"), "SecretValue(***)");
        let binary = decode_private_file_bytes(vec![0xff, b'\n']).unwrap();
        assert_eq!(binary.expose(), &[0xff]);
        assert!(binary.as_utf8().is_none());
        for invalid in [
            vec![],
            vec![b'\n'],
            vec![b'x', 0],
            vec![b'x'; 64 * 1024 + 1],
        ] {
            assert!(decode_private_file_bytes(invalid).is_err());
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn file_provider_refuses_before_reading_existing_or_missing_fixture() {
        use std::io::{Error, ErrorKind, Write};

        let root = crate::secrets::fresh_refusal_test_root("file-provider");
        let existing = root.join("existing");
        fs::File::create_new(&existing)
            .unwrap()
            .write_all(b"synthetic-file-marker")
            .unwrap();
        let missing = root.join("missing");
        let registry = SecretProviders::default();
        for path in [&existing, &missing, Path::new("not-absolute")] {
            let reference = SecretRef::parse(&format!("file:{}", path.display())).unwrap();
            let error = registry.resolve(&reference).unwrap_err();
            assert_eq!(
                error.downcast_ref::<Error>().map(Error::kind),
                Some(ErrorKind::Unsupported)
            );
            assert!(!error.to_string().contains(&path.display().to_string()));
        }
        assert_eq!(fs::read(existing).unwrap(), b"synthetic-file-marker");
        assert!(!missing.try_exists().unwrap());
        assert_eq!(
            fs::read_dir(root)
                .unwrap()
                .collect::<std::io::Result<Vec<_>>>()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    #[cfg(all(test, unix))]
    fn file_provider_refuses_world_readable_or_symlinked_secrets() {
        let dir = temp_dir("refuse");
        let registry = SecretProviders::default();
        // (d) world-readable secret files are refused, never tolerated.
        let path = dir.join("open.file");
        fs::write(&path, b"public-value").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let error = registry
            .resolve(
                &SecretRef::parse(path.to_str().map(|p| format!("file:{p}")).unwrap().as_str())
                    .unwrap(),
            )
            .unwrap_err();
        assert!(error.to_string().contains("owner-only"), "{error}");

        let group_readable = dir.join("group.file");
        fs::write(&group_readable, b"group-value").unwrap();
        fs::set_permissions(&group_readable, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            registry
                .resolve(
                    &SecretRef::parse(
                        group_readable
                            .to_str()
                            .map(|p| format!("file:{p}"))
                            .unwrap()
                            .as_str(),
                    )
                    .unwrap()
                )
                .is_err()
        );

        let target = dir.join("real.file");
        fs::write(&target, b"real-value").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, dir.join("link.file")).unwrap();
        assert!(
            registry
                .resolve(
                    &SecretRef::parse(
                        dir.join("link.file")
                            .to_str()
                            .map(|p| format!("file:{p}"))
                            .unwrap()
                            .as_str(),
                    )
                    .unwrap()
                )
                .is_err()
        );

        // relative paths and missing files fail closed as well
        assert!(
            registry
                .resolve(&SecretRef::parse("file:relative/path").unwrap())
                .is_err()
        );
        assert!(
            registry
                .resolve(
                    &SecretRef::parse(
                        dir.join("missing")
                            .to_str()
                            .map(|p| format!("file:{p}"))
                            .unwrap()
                            .as_str(),
                    )
                    .unwrap()
                )
                .is_err()
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn keychain_reference_requires_service_and_account() {
        let registry = SecretProviders::default();
        let error = registry
            .resolve(&SecretRef::parse("keychain:openai-main").unwrap())
            .unwrap_err();
        assert!(
            error.to_string().contains("service"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn unknown_schemes_fail_closed() {
        let registry = SecretProviders::default();
        assert!(SecretRef::parse("vault:openai-main").is_err());
        let error = registry
            .resolve(&SecretRef {
                scheme: "vault".to_owned(),
                value: "openai-main".to_owned(),
            })
            .unwrap_err();
        assert!(error.to_string().contains("no secret provider"), "{error}");
    }

    #[test]
    fn secret_values_are_redacted_in_debug_and_exposed_only_explicitly() {
        let value = SecretValue::new(b"hidden-bytes".to_vec()).unwrap();
        assert_eq!(format!("{value:?}"), "SecretValue(***)");
        assert_eq!(value.expose(), b"hidden-bytes");
        assert!(SecretValue::new(Vec::new()).is_err());
        drop(value);
    }

    #[test]
    fn run_tokens_bind_run_id_and_expire_with_the_budget() {
        let token = RunToken::mint("0123456789abcdef0123456789abcdef", 3600).unwrap();
        assert_eq!(token.run_id(), "0123456789abcdef0123456789abcdef");
        assert_eq!(token.as_str().len(), 64);
        assert!(token.as_str().bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(token.expires_unix() > 0);
        // the minted value is registered for log redaction on the spot
        let leak = format!("env VMCRATE_RUN_TOKEN={}", token.as_str());
        assert_eq!(crate::secrets::redact(&leak), "env VMCRATE_RUN_TOKEN=***");
        // two mints never share a value
        let other = RunToken::mint("0123456789abcdef0123456789abcdef", 60).unwrap();
        assert_ne!(token.as_str(), other.as_str());
        // negative inputs fail closed
        assert!(RunToken::mint("short", 3600).is_err());
        assert!(RunToken::mint("0123456789abcdef0123456789abcde!", 3600).is_err());
        assert!(RunToken::mint("0123456789abcdef0123456789abcdef", 0).is_err());
    }
}
