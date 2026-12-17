//! Mount security — the fail-closed admission logic for host paths.
//!
//! Fail closed by design: only explicitly whitelisted paths (ALLOWED_MOUNT_ROOTS)
//! can be mounted; system zones are always forbidden; secrets inside mounts are
//! handled by SECRET_POLICY (deny/warn) with a knowing bypass (--force).

use crate::config::{Config, SecretPolicy};
use crate::ui;
use anyhow::{Result, anyhow, bail};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::fs;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

/// The character whitelist shared by every user-facing token that ends up as
/// a file name or inside a guest shell snippet: VM names, SSH users, mount
/// aliases. Alphanumerics plus `_`, `-`, `.`; the first character may not be
/// `.` or `-` (no dotfiles, no option-like names).
fn valid_token(name: &str) -> bool {
    !name.is_empty()
        && name.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// A VM name becomes a file name under the state dir (`<name>.conf`) and is
/// interpolated into guest shell snippets (the provision preamble, the
/// authorized_keys pair tags) — anything outside the whitelist would be a
/// host path traversal or a guest shell injection. Fail closed at the
/// boundary: `Ctx::normalize_name` and `create` both call this.
pub fn check_vm_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("VM name is empty");
    }
    if name.len() > 128 {
        bail!("VM name '{name}' is longer than 128 characters");
    }
    if !valid_token(name) {
        bail!(
            "VM name '{name}': use letters, digits, '_', '-', '.' and start with a letter, digit or '_' (no '/', spaces or quotes)"
        );
    }
    Ok(())
}

/// SSH_USER becomes the ssh target (`user@ip`) and is interpolated into the
/// expect script on the host — the same whitelist as VM names.
pub fn check_ssh_user(user: &str) -> Result<()> {
    if user.is_empty() {
        bail!("SSH user is empty");
    }
    if user.len() > 64 || !valid_token(user) {
        bail!(
            "SSH user '{user}': use letters, digits, '_', '-', '.' (no spaces, quotes or shell characters)"
        );
    }
    Ok(())
}

/// A .conf value is written as one `KEY=value` line and later consumed by the
/// ssh/expect layers — a control character (a newline would forge extra conf
/// keys) is rejected when the value is stored.
pub fn check_conf_value(field: &str, value: &str) -> Result<()> {
    if value.chars().any(char::is_control) {
        bail!("{field}: control characters (including newlines) are not allowed");
    }
    Ok(())
}

/// A mount alias names the shared folder in the guest and becomes a directory
/// under $STATE_DIR/sync/<vm>/ on the host — the same whitelist as VM names.
pub fn check_mount_alias(alias: &str) -> Result<()> {
    if alias.is_empty() {
        bail!("mount alias is empty");
    }
    if alias.len() > 64 || !valid_token(alias) {
        bail!(
            "mount alias '{alias}': use letters, digits, '_', '-', '.' (no '/', spaces or quotes)"
        );
    }
    Ok(())
}

/// Helper/heavy directories we never descend into (the find -prune analogue).
const PRUNE_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    "dist",
    "build",
    ".gradle",
    ".cache",
    "Pods",
    ".tox",
];

/// .env.example/.env.sample/.env.template do not count as secrets.
const ENV_EXEMPT_SUFFIXES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

/// Source-code files are program sources, not secret stores: the `secrets*` /
/// `credentials*` name patterns target data and key files (`secrets.yaml`,
/// `credentials.json`, `id_rsa`), so a project's `src/secrets.rs` or
/// `credentials.go` must not deny a mount. Hardcoded secrets INSIDE source are
/// a content-scanning problem — out of scope for a name scan. Deliberately
/// NOT exempted: .sh, .yaml, .yml, .json, .toml, .ini, .conf, .pem and other
/// formats that routinely carry real credentials.
const SOURCE_CODE_SUFFIXES: &[&str] = &[
    ".rs", ".go", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".kts",
    ".scala", ".swift", ".m", ".mm", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".cs",
    ".rb", ".php", ".dart", ".zig", ".lua", ".ex", ".exs", ".erl", ".hs", ".clj", ".groovy", ".pl",
    ".jl", ".r", ".proto",
];

/// Windows paths cannot enter the Unix lexical ancestry policy. Until native
/// held-directory ancestry covers both allow and protected zones, refuse
/// before probing a candidate path, even for sanitized or forced mounts.
pub(crate) fn require_host_mount_admission() -> Result<()> {
    if cfg!(windows) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "host mount admission is unsupported on Windows: native NTFS ancestry is not verified",
        )
        .into());
    }
    Ok(())
}

#[cfg(windows)]
fn windows_mount_record_is_absent(error: &std::io::Error) -> bool {
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;

    // NotFound also includes a missing parent. That is not evidence that
    // this leaf is absent in the directory just inspected.
    error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32)
}

/// On Windows, reject any recorded or uncertain mount entry without reading
/// its contents. This is a conservative metadata preflight, not authorization
/// to open a mount path or a durable proof of the state root's ancestry.
#[cfg(windows)]
pub(crate) fn require_no_unverified_stored_mounts(
    state: &crate::state::State,
    name: &str,
) -> Result<()> {
    use anyhow::Context as _;
    use std::os::windows::fs::MetadataExt as _;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    check_vm_name(name)?;
    // A name like NUL remains a DOS device even with the .mounts suffix.
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let dos_device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(stem.as_bytes(), [b'C', b'O', b'M', slot] | [b'L', b'P', b'T', slot] if slot.is_ascii_digit());
    if dos_device {
        return require_host_mount_admission()
            .context("VM name is not an ordinary Windows mount-record name");
    }

    let root_is_ordinary = state.dir.is_absolute()
        && fs::symlink_metadata(&state.dir).is_ok_and(|meta| {
            meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
        });
    if !root_is_ordinary {
        return require_host_mount_admission().context("cannot inspect stored mount state");
    }

    match fs::symlink_metadata(state.mounts_file(name)) {
        Err(err) if windows_mount_record_is_absent(&err) => Ok(()),
        _ => require_host_mount_admission()
            .with_context(|| format!("unverified stored mounts for VM '{name}'")),
    }
}

/// is_mount_allowed() analogue: Ok means allowed, Err means forbidden (the warn is already printed).
pub fn is_mount_allowed(cfg: &Config, raw: &Path) -> Result<()> {
    require_host_mount_admission()?;
    // canonicalize before matching: resolves symlinks and `..` first
    let p = match fs::canonicalize(raw) {
        Ok(p) => p,
        Err(_) => {
            crate::logging::audit(
                "mount_denied",
                &raw.to_string_lossy(),
                "path is not resolvable",
            );
            return Err(anyhow!(
                "mounting '{}' is forbidden by the security policy",
                raw.display()
            ));
        }
    };
    let ps = p.to_string_lossy();
    let home = crate::platform::home_dir().to_string_lossy().to_string();

    // hard denials that apply regardless of the whitelist
    let zones = crate::platform::system_zones(crate::platform::detect_host());
    let system_zone = zones.exact.contains(&ps.as_ref())
        || (!home.is_empty() && ps == home)
        || zones.prefixes.iter().any(|s| ps.starts_with(s));
    if system_zone {
        ui::warn(format!("path '{ps}' is inside a system zone — denied"));
        crate::logging::audit("mount_denied", &ps, "system zone");
        return Err(anyhow!(
            "mounting '{ps}' is forbidden by the security policy"
        ));
    }

    // the secrets storage never travels as a mount — not even a subdirectory;
    // the same hard rule guards the OAuth token store (refresh tokens)
    let state = crate::state::State::new(cfg.state_dir.clone());
    let secrets_root = state.secrets_root();
    let secrets_root = fs::canonicalize(&secrets_root).unwrap_or(secrets_root);
    let oauth_root = state.oauth_root();
    let oauth_root = fs::canonicalize(&oauth_root).unwrap_or(oauth_root);
    for (root, label) in [
        (&secrets_root, "the secrets storage"),
        (&oauth_root, "the OAuth token store"),
    ] {
        let rs = root.to_string_lossy().to_string();
        if ps == rs || ps.starts_with(format!("{rs}/").as_str()) {
            ui::warn(format!("path '{ps}' is inside {label} — denied"));
            crate::logging::audit(
                "mount_denied",
                &ps,
                if label.contains("OAuth") {
                    "oauth token store"
                } else {
                    "secrets storage"
                },
            );
            return Err(anyhow!(
                "mounting '{ps}' is forbidden by the security policy"
            ));
        }
    }

    let state_root = fs::canonicalize(&cfg.state_dir).unwrap_or_else(|_| cfg.state_dir.clone());
    let state_root = state_root.to_string_lossy().to_string();
    if ps == state_root || ps.starts_with(format!("{state_root}/").as_str()) {
        ui::warn(format!(
            "path '{ps}' is inside the vmcrate state directory — denied"
        ));
        crate::logging::audit("mount_denied", &ps, "state directory");
        return Err(anyhow!(
            "mounting '{ps}' is forbidden by the security policy"
        ));
    }

    // allowed only from the whitelist
    for root in &cfg.allowed_mount_roots {
        let Ok(r) = fs::canonicalize(root) else {
            continue;
        };
        if !r.is_dir() {
            continue;
        }
        let rs = r.to_string_lossy();
        if ps == rs || ps.starts_with(format!("{rs}/").as_str()) {
            crate::logging::audit("mount_allowed", &ps, "whitelisted root");
            return Ok(());
        }
    }
    ui::warn(format!(
        "path '{ps}' is outside the ALLOWED_MOUNT_ROOTS whitelist ({}),",
        cfg.allowed_mount_roots_raw
    ));
    crate::logging::audit("mount_denied", &ps, "outside ALLOWED_MOUNT_ROOTS");
    Err(anyhow!(
        "mounting '{ps}' is forbidden by the security policy"
    ))
}

/// Build the glob set from SECRET_PATTERNS (file/directory names).
fn build_globset(patterns: &[String]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for pat in patterns {
        if let Ok(g) = Glob::new(pat) {
            b.add(g);
        }
    }
    b.build().expect("valid secret glob patterns")
}

/// Recursive scanner for secret-named files and directories (glob names).
///
/// Two modes (Strategy pattern):
/// - `for_policy_check`: bounded depth, helper dirs pruned — a cheap scan in
///   the spirit of `find … -prune` for the deny/warn policy;
/// - `for_sanitize_copy`: unlimited depth, nothing pruned — a sanitized copy
///   must not leak a single secret, even inside `node_modules`.
pub struct SecretScanner {
    globset: GlobSet,
    max_depth: Option<usize>,
    prune_helper_dirs: bool,
}

impl SecretScanner {
    pub fn for_policy_check(cfg: &Config) -> Self {
        Self {
            globset: build_globset(&cfg.secret_patterns),
            max_depth: Some(cfg.secret_scan_depth),
            prune_helper_dirs: true,
        }
    }

    pub fn for_sanitize_copy(cfg: &Config) -> Self {
        Self {
            globset: build_globset(&cfg.secret_patterns),
            max_depth: None,
            prune_helper_dirs: false,
        }
    }

    pub fn scan(&self, root: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut walk = WalkDir::new(root).follow_links(false);
        if let Some(d) = self.max_depth {
            walk = walk.max_depth(d);
        }
        let mut it = walk.into_iter();
        while let Some(entry) = it.next() {
            let Ok(e) = entry else { continue };
            let name = e.file_name().to_string_lossy();
            // prune: do not descend into helper/heavy directories at all
            if self.prune_helper_dirs
                && e.depth() > 0
                && e.file_type().is_dir()
                && PRUNE_DIRS.contains(&name.as_ref())
            {
                it.skip_current_dir();
                continue;
            }
            if self.globset.is_match(name.as_ref())
                && !ENV_EXEMPT_SUFFIXES
                    .iter()
                    .any(|s| e.path().to_string_lossy().ends_with(s))
                // a source file named like a secret (`src/secrets.rs`) is code,
                // not a credentials store — see SOURCE_CODE_SUFFIXES
                && !SOURCE_CODE_SUFFIXES.iter().any(|s| name.ends_with(s))
            {
                found.push(e.path().to_path_buf());
            }
        }
        found
    }
}

/// Secrets that must not be mounted (bounded depth, helper dirs pruned).
pub fn scan_secrets(cfg: &Config, p: &Path) -> Vec<PathBuf> {
    SecretScanner::for_policy_check(cfg).scan(p)
}

/// Every secret under the root (unbounded) — rsync exclusions for sanitized copies.
pub fn scan_exclusions(cfg: &Config, p: &Path) -> Vec<PathBuf> {
    SecretScanner::for_sanitize_copy(cfg).scan(p)
}

// Diagnostics use '/' between ordinary path components on every host. Keep
// Path::display's lossy rendering for non-Unicode components, and retain native
// display for non-relative or special paths (e.g. a strip_prefix fallback).
fn display_finding_path(path: &Path) -> String {
    let mut rendered = String::new();
    for component in path.components() {
        let Component::Normal(name) = component else {
            return path.display().to_string();
        };
        if !rendered.is_empty() {
            rendered.push('/');
        }
        rendered.push_str(&name.to_string_lossy());
    }
    rendered
}

fn render_mount_findings(root: &Path, findings: &[PathBuf]) -> String {
    let mut list = String::new();
    for finding in findings {
        let rel = finding.strip_prefix(root).unwrap_or(finding);
        list.push_str(&format!("    - {}\n", display_finding_path(rel)));
    }
    list
}

fn secret_findings_allowed(policy: SecretPolicy, force: bool) -> bool {
    force || policy == SecretPolicy::Warn
}

/// A denial comes back as Err; the command prints it and exits.
pub fn check_mount_safety(cfg: &Config, raw: &Path, force: bool) -> Result<()> {
    require_host_mount_admission()?;
    if !raw.is_dir() {
        return Err(anyhow!(
            "the mount path does not exist or is not a directory: {}",
            raw.display()
        ));
    }
    // system zones are always forbidden — force does not help here
    is_mount_allowed(cfg, raw)?;

    let findings = scan_secrets(cfg, raw);
    if !findings.is_empty() {
        let list = render_mount_findings(raw, &findings);
        if secret_findings_allowed(cfg.secret_policy, force) {
            ui::warn(format!(
                "secrets found in '{}' — the AI inside the VM would get access to them!",
                raw.display()
            ));
            eprint!("{list}");
            crate::logging::audit(
                "mount_allowed",
                &raw.display().to_string(),
                &format!(
                    "secret policy {} ({} findings)",
                    if force { "force" } else { "warn" },
                    findings.len()
                ),
            );
        } else {
            crate::logging::audit(
                "mount_denied",
                &raw.display().to_string(),
                &format!("secret policy deny ({} findings)", findings.len()),
            );
            return Err(anyhow!(
                "secret files/directories found in '{}' — mounting is denied:\n{}\n  Options: remove the secrets; mount a sanitized copy instead (--mount PATH:ALIAS:sanitize);\n  bypass knowingly ('mount add ... --force', or the :force flag of --mount on create);\n  VMCRATE_SECRET_POLICY=warn or custom VMCRATE_SECRET_PATTERNS in config.toml",
                raw.display(),
                list
            ));
        }
    }
    Ok(())
}

/// Single decision point for mount admission: a sanitized mount only needs the
/// whitelist (its secrets are excluded from the copy), everything else goes
/// through the full deny/warn/force policy.
pub fn check_mount(cfg: &Config, raw: &Path, flags: &str) -> Result<()> {
    if flags.split(',').any(|f| f == "sanitize") {
        is_mount_allowed(cfg, raw)
    } else {
        check_mount_safety(cfg, raw, flags.split(',').any(|f| f == "force"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::split_patterns;

    fn test_cfg(roots: &[&str], policy: SecretPolicy) -> Config {
        let home = std::env::temp_dir().join(format!("vmcrate-home-{}", std::process::id()));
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
            allowed_mount_roots_raw: roots.join(":"),
            allowed_mount_roots: roots.iter().map(PathBuf::from).collect(),
            ip_wait_seconds: 180,
            secret_patterns: split_patterns(crate::config::DEFAULT_SECRET_PATTERNS),
            secret_policy: policy,
            secret_scan_depth: 4,
            ssh_config_sync: true,
            state_dir: home,
            oauth_raw: std::collections::BTreeMap::new(),
        }
    }

    fn tmpdir(tag: &str) -> crate::testutil::TempDir {
        // IMPORTANT: never std::env::temp_dir() — on macOS it resolves to /var/folders,
        // canonicalizes to /private/var and lands in a system zone.
        // Test dirs live under ~/Dev (outside system zones) and are removed on drop.
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dev = Path::new(&base).join("Dev");
        crate::testutil::TempDir::new(&dev, &format!("vmcrate-sec-{tag}"))
    }

    #[cfg(not(windows))]
    #[test]
    fn system_zones_denied() {
        let cfg = test_cfg(&["/Users/x/Dev"], SecretPolicy::Deny);
        for p in [
            "/",
            "/Users",
            "/System",
            "/System/Library",
            "/Library/Caches",
            "/private/tmp",
            "/etc",
            "/usr/bin",
            "/opt/homebrew",
        ] {
            assert!(
                is_mount_allowed(&cfg, Path::new(p)).is_err(),
                "must be denied: {p}"
            );
        }
        if let Ok(home) = std::env::var("HOME") {
            assert!(is_mount_allowed(&cfg, Path::new(&home)).is_err());
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn whitelist_rules() {
        let root = tmpdir("root");
        let inner = root.join("proj");
        fs::create_dir_all(&inner).unwrap();
        let cfg = test_cfg(&[&root.to_string_lossy()], SecretPolicy::Deny);
        assert!(
            is_mount_allowed(&cfg, &inner).is_ok(),
            "inside the whitelist"
        );
        assert!(
            is_mount_allowed(&cfg, &root).is_ok(),
            "the root itself is allowed"
        );
        assert!(
            is_mount_allowed(&cfg, Path::new("/Users/nobody/else")).is_err(),
            "outside the whitelist"
        );
        // a tricky path must not slip through via the "/opt" prefix
        assert!(is_mount_allowed(&cfg, Path::new("/optfoo")).is_err());
    }

    /// C4 isolation class (a), hostile copy/mount paths at the mount-policy
    /// layer: canonicalization happens BEFORE the whitelist match, so a `..`
    /// climb and a symlink planted inside a whitelisted root can never smuggle
    /// an outside directory through, and a dangling (unresolvable) path is
    /// denied outright. Scope note: the Tart copy path streams a tar archive
    /// and the hostile-path refusals for the micro path live host-side in the
    /// vmicro repo; this pins the vmcrate mount-policy refusals
    /// (ALLOWED_MOUNT_ROOTS) themselves.
    #[test]
    #[cfg(all(test, unix))]
    fn traversal_and_symlink_escape_never_match_the_mount_whitelist() {
        let root = tmpdir("escape-root");
        let outside = tmpdir("escape-outside");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        // a symlink inside the whitelist pointing outside it
        std::os::unix::fs::symlink(&outside, proj.join("escape")).unwrap();
        // a dangling symlink does not resolve at all
        std::os::unix::fs::symlink(root.join("missing-target"), proj.join("dangling")).unwrap();
        let cfg = test_cfg(&[&root.to_string_lossy()], SecretPolicy::Deny);

        assert!(
            is_mount_allowed(&cfg, &proj).is_ok(),
            "the honest in-whitelist path stays allowed"
        );
        assert!(
            is_mount_allowed(&cfg, &proj.join("escape")).is_err(),
            "a symlink out of the whitelist must resolve to the target and be denied"
        );
        assert!(
            is_mount_allowed(&cfg, &proj.join("dangling")).is_err(),
            "an unresolvable path must be denied"
        );
        assert!(
            is_mount_allowed(&cfg, &proj.join("..").join("..")).is_err(),
            "a `..` climb out of the whitelist must resolve and be denied"
        );
        assert!(
            is_mount_allowed(&cfg, &proj.join("..").join("proj")).is_ok(),
            "a `..` hop that stays inside the whitelist stays allowed"
        );
    }

    #[test]
    fn scan_finds_secrets_and_skips_helpers() {
        let root = tmpdir("scan");
        fs::create_dir_all(root.join("proj/.git/objects")).unwrap();
        fs::create_dir_all(root.join("proj/.ssh")).unwrap();
        fs::create_dir_all(root.join("proj/node_modules/pkg")).unwrap();
        fs::create_dir_all(root.join("proj/deep/a/b/c/d")).unwrap();
        fs::write(root.join("proj/.ssh/id_rsa"), "x").unwrap();
        fs::write(root.join("proj/.env"), "A=1").unwrap();
        fs::write(root.join("proj/server.pem"), "x").unwrap();
        fs::write(root.join("proj/.env.example"), "A=1").unwrap();
        fs::write(root.join("proj/.git/objects/old.pem"), "x").unwrap();
        fs::write(root.join("proj/node_modules/pkg/key.pem"), "x").unwrap();
        fs::write(root.join("proj/deep/a/b/c/d/.env"), "A=1").unwrap(); // deeper than SECRET_SCAN_DEPTH

        let cfg = test_cfg(&[&root.to_string_lossy()], SecretPolicy::Deny);
        let found = scan_secrets(&cfg, &root.join("proj"));
        let mut relative_paths: Vec<&Path> = found
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap())
            .collect();
        relative_paths.sort_unstable();
        let proj = Path::new("proj");
        assert_eq!(
            relative_paths,
            [
                proj.join(".env"),
                proj.join(".ssh"),
                proj.join(".ssh").join("id_rsa"),
                proj.join("server.pem"),
            ],
            "only these secrets should be found; examples, helper dirs, and deeper entries are excluded"
        );
        let names: Vec<_> = relative_paths
            .into_iter()
            .map(display_finding_path)
            .collect();
        assert_eq!(
            names,
            [
                "proj/.env",
                "proj/.ssh",
                "proj/.ssh/id_rsa",
                "proj/server.pem"
            ]
        );
    }

    #[test]
    fn source_files_named_like_secrets_are_not_findings() {
        // `secrets*` targets data/key files; a Rust/Go/Python/TS module named
        // `secrets.rs`/`credentials.go`/`secrets.py` is program source. Data
        // formats keep their status (secrets.yaml, credentials.json), as do
        // extension-less key files (id_rsa).
        let root = tmpdir("scan-src");
        let proj = root.join("proj");
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::write(proj.join("src/secrets.rs"), "pub struct Token;\n").unwrap();
        fs::write(proj.join("src/credentials.go"), "package main\n").unwrap();
        fs::write(proj.join("src/secrets.py"), "TOKEN = ''\n").unwrap();
        fs::write(proj.join("src/secrets.ts"), "export const x = 1\n").unwrap();
        fs::write(proj.join("secrets.yaml"), "token: x\n").unwrap();
        fs::write(proj.join("credentials.json"), "{}\n").unwrap();

        let cfg = test_cfg(&[&root.to_string_lossy()], SecretPolicy::Deny);
        let found = scan_secrets(&cfg, &proj);
        let mut relative_paths: Vec<&Path> = found
            .iter()
            .map(|p| p.strip_prefix(&proj).unwrap())
            .collect();
        relative_paths.sort_unstable();
        assert_eq!(
            relative_paths,
            [Path::new("credentials.json"), Path::new("secrets.yaml")],
            "only data files should be findings"
        );
    }

    #[test]
    #[cfg(unix)]
    fn finding_display_preserves_unix_backslash_and_lossy_name() {
        use std::os::unix::ffi::OsStrExt;
        let parent = Path::new(r"proj\literal");
        let file = std::ffi::OsStr::from_bytes(b"key-\xFF.pem");
        assert_eq!(
            display_finding_path(&parent.join(file)),
            r"proj\literal/key-�.pem"
        );
    }

    #[test]
    fn scanner_scans_a_root_named_like_a_helper_dir() {
        // a project directory may literally be called `target` — the prune
        // rule applies to nested helper dirs (depth > 0), never to the root
        let root = tmpdir("scan-root");
        let proj = root.join("target");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".env"), "A=1").unwrap();
        fs::create_dir_all(proj.join("target")).unwrap(); // a nested one IS pruned

        let cfg = test_cfg(&[&root.to_string_lossy()], SecretPolicy::Deny);
        let found = scan_secrets(&cfg, &proj);
        assert!(
            found.iter().any(|p| p.ends_with(".env")),
            "the root itself must be scanned: {found:?}"
        );
    }

    #[test]
    fn mount_denial_renders_a_nested_finding_with_slash_separators() {
        let root = tmpdir("finding-report");
        let proj = root.join("proj");
        let nested = proj.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("server.pem"), "x").unwrap();

        let deny = test_cfg(&[&proj.to_string_lossy()], SecretPolicy::Deny);
        let report = render_mount_findings(&proj, &scan_secrets(&deny, &proj));
        assert_eq!(report, "    - nested/server.pem\n");
        #[cfg(not(windows))]
        {
            let error = check_mount_safety(&deny, &proj, false)
                .unwrap_err()
                .to_string();
            assert!(error.contains(&report), "{error}");
        }
    }

    #[test]
    fn secret_finding_policy_is_independent_of_host_path_admission() {
        assert!(!secret_findings_allowed(SecretPolicy::Deny, false));
        assert!(secret_findings_allowed(SecretPolicy::Deny, true));
        assert!(secret_findings_allowed(SecretPolicy::Warn, false));
        assert!(secret_findings_allowed(SecretPolicy::Warn, true));
    }

    #[cfg(windows)]
    #[test]
    fn windows_mount_record_absence_excludes_missing_parent() {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};

        let missing_file = std::io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND as i32);
        let missing_parent = std::io::Error::from_raw_os_error(ERROR_PATH_NOT_FOUND as i32);
        assert!(windows_mount_record_is_absent(&missing_file));
        assert_eq!(missing_parent.kind(), std::io::ErrorKind::NotFound);
        assert!(!windows_mount_record_is_absent(&missing_parent));
        assert!(!windows_mount_record_is_absent(&std::io::Error::from(
            std::io::ErrorKind::NotFound
        )));
    }

    #[cfg(windows)]
    #[test]
    fn windows_mount_policy_refuses_before_path_resolution_even_for_force_and_sanitize() {
        let raw = Path::new(r"Q:\not-resolved-by-vmcrate");
        let cfg = test_cfg(&[r"Q:\"], SecretPolicy::Warn);
        for result in [
            is_mount_allowed(&cfg, raw),
            check_mount_safety(&cfg, raw, true),
            check_mount(&cfg, raw, "sanitize,force"),
        ] {
            let error = result.unwrap_err();
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::Unsupported,
                "{error:#}"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn policies_deny_warn_force() {
        let root = tmpdir("policy");
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".env"), "A=1").unwrap();

        let deny = test_cfg(&[&root.to_string_lossy()], SecretPolicy::Deny);
        let err = check_mount_safety(&deny, &proj, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("secret files/directories found"), "{err}");
        assert!(err.contains("mount add ... --force"), "{err}");

        assert!(
            check_mount_safety(&deny, &proj, true).is_ok(),
            "force overrides deny"
        );
        let warn = test_cfg(&[&root.to_string_lossy()], SecretPolicy::Warn);
        assert!(
            check_mount_safety(&warn, &proj, false).is_ok(),
            "warn lets it through"
        );

        // a non-directory and a system zone
        assert!(check_mount_safety(&deny, &root.join("no-such-file"), false).is_err());
        assert!(
            check_mount_safety(&deny, Path::new("/etc"), true).is_err(),
            "force does not save it"
        );
    }
}

/// The token policy behind every user-facing name that ends up as a file name
/// or inside a guest shell snippet.
#[cfg(test)]
mod token_policy_tests {
    use super::*;

    #[test]
    fn vm_names_reject_traversal_and_shell_metacharacters() {
        for bad in [
            "",        // empty
            "../evil", // host path traversal
            "a/b",     // path separator
            "/abs",    // absolute path
            "a b",     // whitespace breaks argv and ssh targets
            "a'b",     // breaks the single-quoted guest preamble
            "a\"b",    // breaks the expect Tcl string
            "a$(id)b", // command substitution
            "a`id`b",  // command substitution
            "a;b",     // shell separator
            "a|b",     // shell pipe
            ".hidden", // dotfile state entries
            "-flag",   // option-like name
        ] {
            assert!(check_vm_name(bad).is_err(), "must reject '{bad}'");
        }
        for good in ["sandbox-dev", "my_proj-2.0", "Web1", "x_1-y.z"] {
            assert!(check_vm_name(good).is_ok(), "must accept '{good}'");
        }
        let long = "a".repeat(129);
        assert!(
            check_vm_name(&long).is_err(),
            "over-long names are rejected"
        );
    }

    #[test]
    fn ssh_user_rejects_injection_into_expect_and_targets() {
        for bad in [
            "",
            "a b",
            "a;b",
            "a'b",
            "a\"b",
            "a$(id)b",
            "user@host",
            "a/b",
        ] {
            assert!(check_ssh_user(bad).is_err(), "must reject '{bad}'");
        }
        assert!(check_ssh_user("admin").is_ok());
        assert!(check_ssh_user("deploy_user.v2").is_ok());
    }

    #[test]
    fn conf_values_must_be_single_line() {
        // a newline in a value forges extra KEY=value lines in .conf
        assert!(check_conf_value("SSH_PASSWORD", "p\nSSH_PASSWORD=evil").is_err());
        assert!(check_conf_value("SSH_PASSWORD", "p\rInjected=1").is_err());
        assert!(check_conf_value("SSH_PASSWORD", "p@ss w0rd!\"'[&]").is_ok());
        assert!(check_conf_value("BASE_IMAGE", "ghcr.io/x/y:latest").is_ok());
    }

    #[test]
    fn mount_aliases_reject_traversal() {
        for bad in ["", ".", "..", "../up", "a/b", "a b", "a\"b", ".hidden"] {
            assert!(check_mount_alias(bad).is_err(), "must reject '{bad}'");
        }
        assert!(check_mount_alias("work").is_ok());
        assert!(check_mount_alias("my.dir-v2").is_ok());
    }

    #[test]
    fn token_length_boundaries_are_exact() {
        // exactly at the limit is accepted, one more is rejected — the
        // boundary is part of the contract, not an implementation detail
        let name128 = "a".repeat(128);
        assert!(check_vm_name(&name128).is_ok());
        assert!(check_vm_name(&format!("{name128}a")).is_err());

        let user64 = "u".repeat(64);
        assert!(check_ssh_user(&user64).is_ok());
        assert!(check_ssh_user(&format!("{user64}u")).is_err());

        let alias64 = "a".repeat(64);
        assert!(check_mount_alias(&alias64).is_ok());
        assert!(check_mount_alias(&format!("{alias64}a")).is_err());
    }
}
