//! vmcrate configuration.
//!
//! Source priority (weakest to strongest):
//!   defaults → config.toml (~/.config/vmcrate/config.toml)
//!          → VMCRATE_* environment variables (on top of everything).
//!
//! Config keys are UPPER_SNAKE internally (TOML is snake_case, flattened one
//! level: `[image] linux = …` → IMAGE_LINUX); environment variables carry the
//! `VMCRATE_` prefix (VMCRATE_BACKEND, VMCRATE_STATE_DIR, VMCRATE_LOCALE, …).
//! The state dir is `~/.vmcrate` (overridable via VMCRATE_STATE_DIR).

use crate::backends::BackendKind;
use crate::i18n::Locale;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{env, fs};

/// One OAuth provider: identity from the configuration, endpoints from the
/// configuration or the built-in catalog. The client secret (when the
/// provider demands one for the code exchange) stays on the host together
/// with the refresh token.
#[derive(Debug, Clone)]
pub struct OauthProvider {
    /// Provider key used in configuration.
    pub name: String,
    /// OAuth client identifier.
    pub client_id: String,
    /// OAuth client secret, if required by the provider.
    pub client_secret: String,
    /// Authorization endpoint URL.
    pub auth_url: String,
    /// Token exchange endpoint URL.
    pub token_url: String,
    /// RFC 7009 revocation endpoint when the provider publishes one.
    pub revocation_url: String,
    /// Requested OAuth scopes.
    pub scopes: Vec<String>,
}

/// Default secret glob patterns (whitespace separated).
pub const DEFAULT_SECRET_PATTERNS: &str = ".ssh .aws .gnupg .kube .docker .netrc .npmrc .pypirc \
    .env .env.* .git-credentials .pgpass id_rsa* id_ed25519* id_ecdsa* *.pem *.p12 *.pfx *.ppk \
    *.keystore *.jks *.ovpn credentials* secrets*";

/// Default values.
const DEF_TART_BIN: &str = "tart";
const DEF_VETU_BIN: &str = "vetu";
const DEF_MICRO_BIN: &str = "vmicro";
const DEF_HYPERV_POWERSHELL: &str = "powershell.exe";
const DEF_HYPERV_VMCONNECT: &str = "vmconnect.exe";
const DEF_VM_NAME_PREFIX: &str = "sandbox-";
const DEF_IMAGE: &str = "ghcr.io/cirruslabs/macos-tahoe-base:latest";
/// Catalog default for Linux guests (cirruslabs/linux-image-templates).
const DEF_LINUX_IMAGE: &str = "ghcr.io/cirruslabs/ubuntu:latest";
const DEF_MACOS_OS: &str = "macos";
const DEF_LINUX_OS: &str = "linux";
const DEF_SSH_USER: &str = "admin";
const DEF_SSH_PASSWORD: &str = "admin";
const DEF_CPU: &str = "4";
const DEF_MEMORY_MB: &str = "4096";
const DEF_DISK_GB: &str = "60";
const DEF_IP_WAIT_SECONDS: u64 = 180;
const DEF_SECRET_POLICY: &str = "deny";
const DEF_SECRET_SCAN_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Action taken when secret-like files appear in a workspace mount.
pub enum SecretPolicy {
    /// Reject the operation when a secret pattern matches.
    Deny,
    /// Allow the operation and report matching paths.
    Warn,
}

/// Resolved vmcrate settings from defaults, file configuration, and environment.
#[derive(Debug, Clone)]
pub struct Config {
    /// Tart executable path or name.
    pub tart_bin: String,
    /// The vetu backend binary (VETU_BIN; only meaningful with BACKEND=vetu).
    pub vetu_bin: String,
    /// The micro backend binary (MICRO_BIN; only meaningful with
    /// BACKEND=micro): the pinned external `vmicro` binary the adapter
    /// shells out to (ADR-0001 pattern; docs/micro/contract.md).
    pub micro_bin: String,
    /// The Hyper-V PowerShell binary (HYPERV_POWERSHELL; only meaningful with
    /// BACKEND=hyperv). The legacy `VMCRATE_HYPERV_POWERSHELL` env override
    /// stays strongest through the loader (and is the adapter-level fallback).
    pub hyperv_powershell: String,
    /// The Hyper-V Enhanced Session viewer (HYPERV_VMCONNECT; only meaningful
    /// with BACKEND=hyperv). Same layering as [`Config::hyperv_powershell`].
    pub hyperv_vmconnect: String,
    /// Which hypervisor backend drives the VMs (BACKEND). Reserved kinds
    /// (`avf`, `qemu`) parse fine and fail closed at the first API call.
    /// The CLI spells this axis `--driver` (M1.4; `--backend` is the
    /// deprecated alias), while the persisted config key stays `backend`
    /// so old configs keep parsing unchanged.
    pub backend: BackendKind,
    /// Interface language for user-facing output (LOCALE; VMCRATE_LOCALE).
    pub locale: Locale,
    /// Prefix automatically applied to short VM names.
    pub vm_name_prefix: String,
    /// Per-guest default images (IMAGE_MACOS / IMAGE_LINUX); macos follows
    /// the legacy DEFAULT_IMAGE key when unset, so old configs keep working.
    pub image_macos: String,
    /// Default image for Linux guests.
    pub image_linux: String,
    /// Default guest OS for newly created VMs.
    pub default_os: String,
    /// Default SSH user for guests.
    pub default_ssh_user: String,
    /// Default SSH password for guests.
    pub default_ssh_password: String,
    /// Default virtual CPU count.
    pub default_cpu: String,
    /// Default memory in MiB.
    pub default_memory_mb: String,
    /// Default disk size in GiB.
    pub default_disk_gb: String,
    /// Mount whitelist: the raw string (for messages) and the parsed paths.
    pub allowed_mount_roots_raw: String,
    /// Parsed host paths permitted as mount roots.
    pub allowed_mount_roots: Vec<PathBuf>,
    /// Timeout in seconds for waiting for a guest IP address.
    pub ip_wait_seconds: u64,
    /// Glob patterns used to identify secret-like files.
    pub secret_patterns: Vec<String>,
    /// Policy applied when secret-like files are found.
    pub secret_policy: SecretPolicy,
    /// Maximum directory depth for secret scanning.
    pub secret_scan_depth: usize,
    /// Auto-update of sandbox Host entries in ~/.ssh/config (SSH_CONFIG_SYNC).
    pub ssh_config_sync: bool,
    /// Directory for vmcrate state and private credentials.
    pub state_dir: PathBuf,
    /// Raw `OAUTH_*` keys collected from config.toml and the environment —
    /// assembled into providers on demand by [`Config::oauth_provider`] (an
    /// unfinished provider section must not break unrelated commands).
    pub oauth_raw: BTreeMap<String, String>,
}

impl Config {
    /// normalize_name: add the prefix unless the user already typed it.
    pub fn normalize_name(&self, raw: &str) -> String {
        normalize_name(&self.vm_name_prefix, raw)
    }

    /// Assemble + validate one OAuth provider on demand (fail closed at
    /// command time — an unfinished provider section must not break unrelated
    /// commands). Endpoints come from the configuration or the built-in
    /// catalog; the client id always comes from the configuration.
    pub fn oauth_provider(&self, name: &str) -> Result<OauthProvider> {
        crate::oauth::check_provider_name(name)?;
        let upper = name.to_ascii_uppercase();
        let mut fields: BTreeMap<&'static str, String> = BTreeMap::new();
        for (k, v) in &self.oauth_raw {
            if let Some((p, f)) = split_oauth_key(k)
                && p == upper
            {
                fields.insert(f, v.clone());
            }
        }
        let key_of = |f: &str| format!("OAUTH_{upper}_{f}");
        let catalog = oauth_catalog(&upper);
        let client_id = fields.get("CLIENT_ID").cloned().unwrap_or_default();
        if client_id.is_empty() {
            bail!(
                "OAuth provider '{name}' is not configured — add to ~/.config/vmcrate/config.toml:\n  [oauth_{name}]\n  client_id = \"…\"{}",
                if catalog.is_some() {
                    "   # endpoints are built in (scopes optional)"
                } else {
                    "\n  auth_url = \"…\"\n  token_url = \"…\"   # built-in catalog: github, google"
                }
            );
        }
        let or_catalog = |field: &str, idx: usize| {
            fields
                .get(field)
                .cloned()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| catalog.map(|c| c[idx].to_string()).unwrap_or_default())
        };
        let auth_url = or_catalog("AUTH_URL", 0);
        if auth_url.is_empty() {
            bail!(
                "OAuth provider '{name}': {} is missing (built-in catalog: github, google)",
                key_of("AUTH_URL")
            );
        }
        let token_url = or_catalog("TOKEN_URL", 1);
        if token_url.is_empty() {
            bail!(
                "OAuth provider '{name}': {} is missing (built-in catalog: github, google)",
                key_of("TOKEN_URL")
            );
        }
        let revocation_url = or_catalog("REVOCATION_URL", 2);
        crate::oauth::validate_endpoint_url(&auth_url, &key_of("AUTH_URL"))?;
        crate::oauth::validate_endpoint_url(&token_url, &key_of("TOKEN_URL"))?;
        if !revocation_url.is_empty() {
            crate::oauth::validate_endpoint_url(&revocation_url, &key_of("REVOCATION_URL"))?;
        }
        Ok(OauthProvider {
            name: name.to_string(),
            client_id,
            client_secret: fields
                .get("CLIENT_SECRET")
                .cloned()
                .filter(|v| !v.is_empty())
                .unwrap_or_default(),
            auth_url,
            token_url,
            revocation_url,
            scopes: fields
                .get("SCOPES")
                .map(|s| {
                    s.split([',', ' '])
                        .filter(|x| !x.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// The default image for a guest OS — `create` uses it when --image is absent.
    pub fn image_for(&self, guest: crate::platform::GuestOs) -> &str {
        match guest {
            crate::platform::GuestOs::Linux => &self.image_linux,
            crate::platform::GuestOs::Macos | crate::platform::GuestOs::Windows => {
                &self.image_macos
            }
        }
    }
}

/// The known provider field suffixes, longest first (suffix disambiguation).
const OAUTH_FIELDS: &[&str] = &[
    "REVOCATION_URL",
    "CLIENT_SECRET",
    "TOKEN_URL",
    "CLIENT_ID",
    "AUTH_URL",
    "SCOPES",
];

/// Split `OAUTH_<PROVIDER>_<FIELD>` into (provider, field); None for keys
/// without a known field suffix.
fn split_oauth_key(key: &str) -> Option<(String, &'static str)> {
    let rest = key.strip_prefix("OAUTH_")?;
    for field in OAUTH_FIELDS {
        let suffix = format!("_{field}");
        if let Some(name) = rest.strip_suffix(&suffix)
            && !name.is_empty()
        {
            return Some((name.to_string(), field));
        }
    }
    None
}

/// Built-in endpoint catalog: [authorize, token, revoke]. The client_id (and
/// secret, when the provider demands one) always comes from the configuration.
fn oauth_catalog(name: &str) -> Option<[&'static str; 3]> {
    match name {
        "GITHUB" => Some([
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            "", // GitHub publishes no RFC 7009 revocation endpoint
        ]),
        "GOOGLE" => Some([
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            "https://oauth2.googleapis.com/revoke",
        ]),
        _ => None,
    }
}

/// Add `prefix` to a name unless it is already present.
pub fn normalize_name(prefix: &str, raw: &str) -> String {
    if raw.starts_with(prefix) {
        raw.to_string()
    } else {
        format!("{prefix}{raw}")
    }
}

/// ALLOWED_MOUNT_ROOTS: roots separated by ':'.
pub fn split_roots(raw: &str) -> Vec<PathBuf> {
    raw.split(':')
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// SECRET_PATTERNS: glob names separated by whitespace.
pub fn split_patterns(raw: &str) -> Vec<String> {
    raw.split_whitespace().map(str::to_string).collect()
}

/// Untyped config values, filled layer by layer.
#[derive(Default)]
struct RawConfig {
    tart_bin: Option<String>,
    vetu_bin: Option<String>,
    micro_bin: Option<String>,
    hyperv_powershell: Option<String>,
    hyperv_vmconnect: Option<String>,
    /// The persisted `backend` key (the CLI flag is `--driver` since M1.4).
    backend: Option<String>,
    locale: Option<String>,
    vm_name_prefix: Option<String>,
    default_image: Option<String>,
    image_macos: Option<String>,
    image_linux: Option<String>,
    default_os: Option<String>,
    default_ssh_user: Option<String>,
    default_ssh_password: Option<String>,
    default_cpu: Option<String>,
    default_memory_mb: Option<String>,
    default_disk_gb: Option<String>,
    allowed_mount_roots: Option<String>,
    ip_wait_seconds: Option<String>,
    secret_patterns: Option<String>,
    secret_policy: Option<String>,
    secret_scan_depth: Option<String>,
    ssh_config_sync: Option<String>,
    state_dir: Option<String>,
    /// Everything starting with `OAUTH_` (provider definitions).
    oauth_raw: BTreeMap<String, String>,
}

impl RawConfig {
    fn set_by_key(&mut self, key: &str, val: String) {
        // OAuth provider sections arrive as flattened keys (OAUTH_GITHUB_CLIENT_ID)
        if key.starts_with("OAUTH_") {
            self.oauth_raw.insert(key.to_string(), val);
            return;
        }
        match key {
            "TART_BIN" => self.tart_bin = Some(val),
            "VETU_BIN" => self.vetu_bin = Some(val),
            "MICRO_BIN" => self.micro_bin = Some(val),
            "HYPERV_POWERSHELL" => self.hyperv_powershell = Some(val),
            "HYPERV_VMCONNECT" => self.hyperv_vmconnect = Some(val),
            "BACKEND" => self.backend = Some(val),
            "LOCALE" => self.locale = Some(val),
            "VM_NAME_PREFIX" => self.vm_name_prefix = Some(val),
            "DEFAULT_IMAGE" => self.default_image = Some(val),
            "IMAGE_MACOS" => self.image_macos = Some(val),
            "IMAGE_LINUX" => self.image_linux = Some(val),
            "DEFAULT_OS" => self.default_os = Some(val),
            "DEFAULT_SSH_USER" => self.default_ssh_user = Some(val),
            "DEFAULT_SSH_PASSWORD" => self.default_ssh_password = Some(val),
            "DEFAULT_CPU" => self.default_cpu = Some(val),
            "DEFAULT_MEMORY_MB" => self.default_memory_mb = Some(val),
            "DEFAULT_DISK_GB" => self.default_disk_gb = Some(val),
            "ALLOWED_MOUNT_ROOTS" => self.allowed_mount_roots = Some(val),
            "IP_WAIT_SECONDS" => self.ip_wait_seconds = Some(val),
            "SECRET_PATTERNS" => self.secret_patterns = Some(val),
            "SECRET_POLICY" => self.secret_policy = Some(val),
            "SECRET_SCAN_DEPTH" => self.secret_scan_depth = Some(val),
            "SSH_CONFIG_SYNC" => self.ssh_config_sync = Some(val),
            "STATE_DIR" => self.state_dir = Some(val),
            _ => {}
        }
    }

    fn apply_map(&mut self, m: &BTreeMap<String, String>) {
        for (k, v) in m {
            if !v.is_empty() {
                self.set_by_key(k, v.clone());
            }
        }
    }

    fn apply_env(&mut self, getenv: &dyn Fn(&str) -> Option<String>) {
        const KEYS: &[&str] = &[
            "TART_BIN",
            "VETU_BIN",
            "MICRO_BIN",
            "HYPERV_POWERSHELL",
            "HYPERV_VMCONNECT",
            "BACKEND",
            "VM_NAME_PREFIX",
            "DEFAULT_IMAGE",
            "IMAGE_MACOS",
            "IMAGE_LINUX",
            "DEFAULT_OS",
            "DEFAULT_SSH_USER",
            "DEFAULT_SSH_PASSWORD",
            "DEFAULT_CPU",
            "DEFAULT_MEMORY_MB",
            "DEFAULT_DISK_GB",
            "ALLOWED_MOUNT_ROOTS",
            "IP_WAIT_SECONDS",
            "SECRET_PATTERNS",
            "SECRET_POLICY",
            "SECRET_SCAN_DEPTH",
            "SSH_CONFIG_SYNC",
            "STATE_DIR",
            "LOCALE",
        ];
        for k in KEYS {
            // every config knob is addressable as VMCRATE_<KEY>
            if let Some(v) = getenv(&format!("VMCRATE_{k}")) {
                self.set_by_key(k, v);
            }
        }
    }

    fn resolve(self) -> Result<Config> {
        let v = |o: &Option<String>, d: &str| o.clone().unwrap_or_else(|| d.to_string());
        let home = crate::platform::home_dir().to_string_lossy().to_string();
        let roots_raw = v(&self.allowed_mount_roots, &format!("{home}/Dev"));
        let policy = match self.secret_policy.as_deref().unwrap_or(DEF_SECRET_POLICY) {
            "deny" => SecretPolicy::Deny,
            "warn" => SecretPolicy::Warn,
            other => bail!("SECRET_POLICY='{other}': must be deny|warn"),
        };
        // Reserved kinds parse fine here and fail closed at the first backend
        // call (the same pattern as the reserved `windows` guest OS). The
        // names removed with the microVM runtime (R0.4c) fail closed right
        // here with the specific removal message.
        let backend = match self.backend.as_deref() {
            None => crate::backends::default_backend(),
            Some(s) => {
                if let Some(message) = BackendKind::removed_backend_error(s) {
                    bail!("{message}");
                }
                BackendKind::parse(s).ok_or_else(|| {
                    anyhow::anyhow!(
                        "BACKEND='{s}': expected tart, vetu, hyperv, or micro \
                         (avf and qemu are reserved)"
                    )
                })?
            }
        };
        // unset → the system LANG decides (ru* → Russian, else English)
        let locale = match self.locale.as_deref() {
            None => Locale::from_lang(env::var("LANG").ok().as_deref()),
            Some(s) => {
                Locale::parse(s).ok_or_else(|| anyhow::anyhow!("LOCALE='{s}': must be en or ru"))?
            }
        };
        let ip_wait_str = self
            .ip_wait_seconds
            .clone()
            .unwrap_or_else(|| DEF_IP_WAIT_SECONDS.to_string());
        let ip_wait = ip_wait_str
            .parse()
            .map_err(|_| anyhow::anyhow!("IP_WAIT_SECONDS='{ip_wait_str}': not a number"))?;
        let depth_str = self
            .secret_scan_depth
            .clone()
            .unwrap_or_else(|| DEF_SECRET_SCAN_DEPTH.to_string());
        let depth = depth_str
            .parse()
            .map_err(|_| anyhow::anyhow!("SECRET_SCAN_DEPTH='{depth_str}': not a number"))?;
        let sync_str = self
            .ssh_config_sync
            .clone()
            .unwrap_or_else(|| "yes".to_string());
        let ssh_config_sync = match sync_str.as_str() {
            "yes" | "true" | "1" => true,
            "no" | "false" | "0" => false,
            other => bail!("SSH_CONFIG_SYNC='{other}': must be yes|no"),
        };
        let default_image = v(&self.default_image, DEF_IMAGE);
        Ok(Config {
            tart_bin: v(&self.tart_bin, DEF_TART_BIN),
            vetu_bin: v(&self.vetu_bin, DEF_VETU_BIN),
            micro_bin: v(&self.micro_bin, DEF_MICRO_BIN),
            hyperv_powershell: v(&self.hyperv_powershell, DEF_HYPERV_POWERSHELL),
            hyperv_vmconnect: v(&self.hyperv_vmconnect, DEF_HYPERV_VMCONNECT),
            backend,
            locale,
            vm_name_prefix: v(&self.vm_name_prefix, DEF_VM_NAME_PREFIX),
            image_macos: v(&self.image_macos, &default_image),
            image_linux: v(&self.image_linux, DEF_LINUX_IMAGE),
            default_os: v(
                &self.default_os,
                match backend {
                    // vetu and micro run Linux guests only
                    BackendKind::Vetu | BackendKind::Micro => DEF_LINUX_OS,
                    _ => DEF_MACOS_OS,
                },
            ),
            default_ssh_user: v(&self.default_ssh_user, DEF_SSH_USER),
            default_ssh_password: v(&self.default_ssh_password, DEF_SSH_PASSWORD),
            default_cpu: v(&self.default_cpu, DEF_CPU),
            default_memory_mb: v(&self.default_memory_mb, DEF_MEMORY_MB),
            default_disk_gb: v(&self.default_disk_gb, DEF_DISK_GB),
            allowed_mount_roots_raw: roots_raw.clone(),
            allowed_mount_roots: split_roots(&roots_raw),
            ip_wait_seconds: ip_wait,
            secret_patterns: split_patterns(&v(&self.secret_patterns, DEFAULT_SECRET_PATTERNS)),
            secret_policy: policy,
            secret_scan_depth: depth,
            ssh_config_sync,
            state_dir: PathBuf::from(v(&self.state_dir, &format!("{home}/.vmcrate"))),
            oauth_raw: self.oauth_raw,
        })
    }
}

/// Config loading: config.toml → VMCRATE_* environment → defaults.
pub fn load() -> Result<Config> {
    let getenv = |k: &str| env::var(k).ok().filter(|v| !v.is_empty());
    let home = crate::platform::home_dir().to_string_lossy().to_string();
    let mut raw = RawConfig::default();

    let toml_path = Path::new(&home).join(".config/vmcrate/config.toml");
    if toml_path.is_file() {
        raw.apply_map(&read_toml(&toml_path)?);
    }

    raw.apply_env(&getenv);
    // OAuth providers are dynamic: every VMCRATE_OAUTH_* variable defines one
    // provider field (VMCRATE_OAUTH_GITHUB_CLIENT_ID → OAUTH_GITHUB_CLIENT_ID)
    for (k, v) in env::vars() {
        if let Some(rest) = k.strip_prefix("VMCRATE_OAUTH_")
            && !rest.is_empty()
            && !v.is_empty()
        {
            raw.set_by_key(&format!("OAUTH_{rest}"), v);
        }
    }
    raw.resolve()
}

fn read_toml(p: &Path) -> Result<BTreeMap<String, String>> {
    let src = fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?;
    let doc: BTreeMap<String, toml::Value> =
        toml::from_str(&src).with_context(|| format!("invalid TOML: {}", p.display()))?;
    Ok(toml_to_map(doc))
}

/// Top-level scalars and one-level tables: `[image] linux = …` → IMAGE_LINUX.
fn toml_to_map(doc: BTreeMap<String, toml::Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, val) in doc {
        let key = k.to_uppercase();
        match val {
            // one-level nested tables flatten into UPPER_SNAKE keys
            toml::Value::Table(t) => {
                for (sk, sv) in t {
                    if let Some(s) = value_to_string(sv) {
                        out.insert(format!("{key}_{sk}").to_uppercase(), s);
                    }
                }
            }
            _ => {
                if let Some(s) = value_to_string(val) {
                    out.insert(key, s);
                }
            }
        }
    }
    out
}

fn value_to_string(v: toml::Value) -> Option<String> {
    match v {
        toml::Value::String(s) => Some(s),
        toml::Value::Integer(i) => Some(i.to_string()),
        toml::Value::Float(f) => Some(f.to_string()),
        toml::Value::Boolean(b) => Some(b.to_string()),
        toml::Value::Datetime(d) => Some(d.to_string()),
        // Root/pattern arrays are joined with the same separator as the sh format.
        toml::Value::Array(a) => {
            let mut parts = Vec::new();
            for item in a {
                parts.push(value_to_string(item)?);
            }
            Some(parts.join(":"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_env_precedence() {
        let mut raw = RawConfig::default();
        raw.set_by_key("ALLOWED_MOUNT_ROOTS", "/Users/u/Dev".to_string()); // as if it came from config.toml
        // environment variables carry the VMCRATE_ prefix — bare names are ignored
        let getenv = |k: &str| (k == "VMCRATE_ALLOWED_MOUNT_ROOTS").then(|| "/data".to_string());
        raw.apply_env(&getenv); // env wins over everything
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.allowed_mount_roots_raw, "/data");
        assert_eq!(cfg.tart_bin, "tart");
        assert_eq!(cfg.vm_name_prefix, "sandbox-");
        assert_eq!(
            cfg.image_macos,
            "ghcr.io/cirruslabs/macos-tahoe-base:latest"
        );
        assert_eq!(cfg.secret_policy, SecretPolicy::Deny);
        assert_eq!(cfg.secret_scan_depth, 4);
        assert_eq!(cfg.ip_wait_seconds, 180);
        assert_eq!(cfg.backend, crate::backends::default_backend());
        assert_eq!(
            cfg.default_os,
            if cfg.backend == BackendKind::Vetu {
                "linux"
            } else {
                "macos"
            }
        );
    }

    #[test]
    fn normalize_name_and_roots() {
        assert_eq!(normalize_name("sandbox-", "dev"), "sandbox-dev");
        assert_eq!(normalize_name("sandbox-", "sandbox-dev"), "sandbox-dev");
        assert_eq!(split_roots("/a:/b:").len(), 2);
        assert_eq!(split_patterns(".env *.pem id_rsa*").len(), 3);
    }

    #[test]
    fn bad_policy_is_error() {
        let mut raw = RawConfig::default();
        raw.set_by_key("SECRET_POLICY", "whatever".to_string());
        assert!(raw.resolve().is_err());
    }

    #[test]
    fn backend_key_parses_and_fails_closed() {
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "tart".to_string());
        assert_eq!(raw.resolve().unwrap().backend, BackendKind::Tart);

        // reserved kinds parse — they fail closed at the first backend call
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "avf".to_string());
        assert_eq!(raw.resolve().unwrap().backend, BackendKind::Avf);

        // unknown values are rejected by the config layer itself
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "virtualbox".to_string());
        let err = raw.resolve().unwrap_err().to_string();
        assert!(err.contains("BACKEND='virtualbox'"), "{err}");

        // R0.4c: the removed microVM names fail closed with the specific
        // removal message instead of the generic unknown-backend text
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "openvmm".to_string());
        let err = raw.resolve().unwrap_err().to_string();
        assert!(err.contains("backend 'openvmm' was removed"), "{err}");
        assert!(err.contains("vmicro project"), "{err}");
    }

    #[test]
    fn locale_key_parses_and_fails_closed() {
        let mut raw = RawConfig::default();
        raw.set_by_key("LOCALE", "ru".to_string());
        assert_eq!(raw.resolve().unwrap().locale, Locale::Ru);

        let mut raw = RawConfig::default();
        raw.set_by_key("LOCALE", "de".to_string());
        let err = raw.resolve().unwrap_err().to_string();
        assert!(err.contains("LOCALE='de'"), "{err}");

        // unset → the system LANG decides; always a valid locale, no panic
        let _ = RawConfig::default().resolve().unwrap().locale;
    }

    #[test]
    fn env_keys_carry_the_vmcrate_prefix() {
        let mut raw = RawConfig::default();
        let getenv = |k: &str| (k == "VMCRATE_TART_BIN").then(|| "/opt/tart".to_string());
        raw.apply_env(&getenv);
        assert_eq!(raw.resolve().unwrap().tart_bin, "/opt/tart");
    }

    #[test]
    fn toml_array_roots_joined() {
        let src = "allowed_mount_roots = [\"/a\", \"/b\"]\nip_wait_seconds = 30\n";
        let doc: BTreeMap<String, toml::Value> = toml::from_str(src).unwrap();
        let strings = doc
            .iter()
            .filter_map(|(k, v)| value_to_string(v.clone()).map(|s| (k.to_uppercase(), s)))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(strings["ALLOWED_MOUNT_ROOTS"], "/a:/b");
        assert_eq!(strings["IP_WAIT_SECONDS"], "30");
    }

    #[test]
    fn toml_keys_map_and_booleans_stringify() {
        let dir = crate::testutil::TempDir::new(Path::new(&env::temp_dir()), "toml");
        let f = dir.path().join("c.toml");
        fs::write(
            &f,
            "ssh_config_sync = false\nstate_dir = \"/s\"\nip_wait_seconds = 5\n",
        )
        .unwrap();
        let m = read_toml(&f).unwrap();
        assert_eq!(m["SSH_CONFIG_SYNC"], "false");
        assert_eq!(m["STATE_DIR"], "/s");
        assert_eq!(m["IP_WAIT_SECONDS"], "5");
    }

    #[test]
    fn ssh_config_sync_values_and_errors() {
        let mut raw = RawConfig::default();
        raw.set_by_key("SSH_CONFIG_SYNC", "maybe".to_string());
        assert!(raw.resolve().is_err());
        let mut raw = RawConfig::default();
        raw.set_by_key("SSH_CONFIG_SYNC", "no".to_string());
        assert!(!raw.resolve().unwrap().ssh_config_sync);
        let mut raw = RawConfig::default();
        raw.set_by_key("SSH_CONFIG_SYNC", "true".to_string());
        assert!(raw.resolve().unwrap().ssh_config_sync);
    }

    #[test]
    fn per_os_image_defaults_and_env_override() {
        let mut raw = RawConfig::default();
        let getenv =
            |k: &str| (k == "VMCRATE_IMAGE_LINUX").then(|| "ghcr.io/x/debian:12".to_string());
        raw.apply_env(&getenv);
        let cfg = raw.resolve().unwrap();
        // macos follows the classic DEFAULT_IMAGE, linux has its own default
        assert_eq!(
            cfg.image_macos,
            "ghcr.io/cirruslabs/macos-tahoe-base:latest"
        );
        assert_eq!(cfg.image_linux, "ghcr.io/x/debian:12");
        assert_eq!(
            cfg.image_for(crate::platform::GuestOs::Linux),
            "ghcr.io/x/debian:12"
        );
        assert_eq!(
            cfg.image_for(crate::platform::GuestOs::Macos),
            "ghcr.io/cirruslabs/macos-tahoe-base:latest"
        );
    }

    #[test]
    fn image_macos_env_override_wins_over_default_image() {
        let mut raw = RawConfig::default();
        let getenv = |k: &str| {
            (k == "VMCRATE_IMAGE_MACOS").then(|| "ghcr.io/x/macos-sonoma:latest".to_string())
        };
        raw.apply_env(&getenv);
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.image_macos, "ghcr.io/x/macos-sonoma:latest");
        // IMAGE_LINUX is untouched
        assert_eq!(cfg.image_linux, "ghcr.io/cirruslabs/ubuntu:latest");
    }

    #[test]
    fn toml_image_table_flattens() {
        // state_dir is top-level; linux lives inside the [image] table
        let src = "state_dir = \"/s\"\n\n[image]\nlinux = \"ghcr.io/x/ubuntu:24.04\"\n";
        let doc: BTreeMap<String, toml::Value> = toml::from_str(src).unwrap();
        let m = toml_to_map(doc);
        assert_eq!(m["IMAGE_LINUX"], "ghcr.io/x/ubuntu:24.04");
        assert_eq!(m["STATE_DIR"], "/s");
    }

    // ---- HYPERV_POWERSHELL / HYPERV_VMCONNECT config parsing (A2.6) ---------

    #[test]
    fn hyperv_bins_default_to_the_windows_tools() {
        let cfg = RawConfig::default().resolve().unwrap();
        assert_eq!(cfg.hyperv_powershell, "powershell.exe");
        assert_eq!(cfg.hyperv_vmconnect, "vmconnect.exe");
    }

    #[test]
    fn hyperv_bins_roundtrip_from_toml_keys() {
        let mut raw = RawConfig::default();
        raw.set_by_key("HYPERV_POWERSHELL", "/opt/pwsh/pwsh.exe".to_string());
        raw.set_by_key("HYPERV_VMCONNECT", r"C:\tools\vmconnect.exe".to_string());
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.hyperv_powershell, "/opt/pwsh/pwsh.exe");
        assert_eq!(cfg.hyperv_vmconnect, r"C:\tools\vmconnect.exe");
    }

    #[test]
    fn hyperv_bins_from_vmcrate_env() {
        let mut raw = RawConfig::default();
        let getenv = |k: &str| match k {
            "VMCRATE_HYPERV_POWERSHELL" => Some("/shim/powershell".to_string()),
            "VMCRATE_HYPERV_VMCONNECT" => Some("/shim/vmconnect".to_string()),
            _ => None,
        };
        raw.apply_env(&getenv);
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.hyperv_powershell, "/shim/powershell");
        assert_eq!(cfg.hyperv_vmconnect, "/shim/vmconnect");
    }

    #[test]
    fn hyperv_bins_env_wins_over_toml() {
        let mut raw = RawConfig::default();
        raw.set_by_key("HYPERV_POWERSHELL", "/from/toml".to_string());
        raw.set_by_key("HYPERV_VMCONNECT", "/from/toml".to_string());
        let getenv = |k: &str| {
            (k == "VMCRATE_HYPERV_POWERSHELL" || k == "VMCRATE_HYPERV_VMCONNECT")
                .then(|| "/from/env".to_string())
        };
        raw.apply_env(&getenv);
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.hyperv_powershell, "/from/env");
        assert_eq!(cfg.hyperv_vmconnect, "/from/env");
    }

    // ---- MICRO_BIN config parsing (M1.3, the VETU_BIN pattern) --------------

    #[test]
    fn micro_bin_defaults_to_the_pinned_binary_name() {
        let cfg = RawConfig::default().resolve().unwrap();
        assert_eq!(cfg.micro_bin, "vmicro");
    }

    #[test]
    fn micro_bin_roundtrips_from_toml_and_env_keys() {
        // TOML key
        let mut raw = RawConfig::default();
        raw.set_by_key("MICRO_BIN", "/opt/vmicro/bin/vmicro".to_string());
        assert_eq!(raw.resolve().unwrap().micro_bin, "/opt/vmicro/bin/vmicro");

        // VMCRATE_ env wins over the TOML layer
        let mut raw = RawConfig::default();
        raw.set_by_key("MICRO_BIN", "/from/toml".to_string());
        let getenv = |k: &str| (k == "VMCRATE_MICRO_BIN").then(|| "/from/env".to_string());
        raw.apply_env(&getenv);
        assert_eq!(raw.resolve().unwrap().micro_bin, "/from/env");
    }

    /// M1.3: BACKEND=micro parses as the live vmicro adapter kind and its
    /// default OS is linux; the removed microVM names keep their specific
    /// removal error (never `micro`).
    #[test]
    fn micro_backend_parses_with_linux_default_os() {
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "micro".to_string());
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.backend, BackendKind::Micro);
        assert_eq!(cfg.default_os, "linux");

        // the removed spellings still fail closed with the removal message
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "microvm".to_string());
        let err = raw.resolve().unwrap_err().to_string();
        assert!(err.contains("backend 'microvm' was removed"), "{err}");
    }
}
