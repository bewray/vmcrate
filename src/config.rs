//! Конфигурация tartctl.
//!
//! Приоритет источников (от слабого к сильному):
//!   дефолты → config.toml (~/.config/tartctl/config.toml)
//!          → config.sh (SANDBOX_CONFIG, иначе ./config.sh — совместимость с bash-версией)
//!          → переменные окружения SANDBOX_* / TART_BIN (поверх всего).
//!
//! Ключи config.sh совпадают с sandbox.sh 1:1; новый формат — TOML с snake_case.

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{env, fs};

/// Глоб-шаблоны секретов по умолчанию (как в sandbox.sh, через пробел).
pub const DEFAULT_SECRET_PATTERNS: &str = ".ssh .aws .gnupg .kube .docker .netrc .npmrc .pypirc \
    .env .env.* .git-credentials .pgpass id_rsa* id_ed25519* id_ecdsa* *.pem *.p12 *.pfx *.ppk \
    *.keystore *.jks *.ovpn credentials* secrets*";

/// Значения по умолчанию — дословно из sandbox.sh.
const DEF_TART_BIN: &str = "tart";
const DEF_VM_NAME_PREFIX: &str = "sandbox-";
const DEF_IMAGE: &str = "ghcr.io/cirruslabs/macos-tahoe-base:latest";
const DEF_OS: &str = "macos";
const DEF_SSH_USER: &str = "admin";
const DEF_SSH_PASSWORD: &str = "admin";
const DEF_CPU: &str = "4";
const DEF_MEMORY_MB: &str = "4096";
const DEF_DISK_GB: &str = "60";
const DEF_IP_WAIT_SECONDS: u64 = 180;
const DEF_SECRET_POLICY: &str = "deny";
const DEF_SECRET_SCAN_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPolicy {
    Deny,
    Warn,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub tart_bin: String,
    pub vm_name_prefix: String,
    pub default_image: String,
    pub default_os: String,
    pub default_ssh_user: String,
    pub default_ssh_password: String,
    pub default_cpu: String,
    pub default_memory_mb: String,
    /// Зарезервировано под roadmap-фичу `--disk` (в bash-версии тоже не применяется).
    #[allow(dead_code)]
    pub default_disk_gb: String,
    /// Белый список корней маунтов: исходная строка (для сообщений) и разобранные пути.
    pub allowed_mount_roots_raw: String,
    pub allowed_mount_roots: Vec<PathBuf>,
    pub ip_wait_seconds: u64,
    pub secret_patterns: Vec<String>,
    pub secret_policy: SecretPolicy,
    pub secret_scan_depth: usize,
    pub state_dir: PathBuf,
}

impl Config {
    /// norm_name: добавляем префикс, если пользователь его не указал.
    pub fn norm_name(&self, raw: &str) -> String {
        norm_name(&self.vm_name_prefix, raw)
    }
}

pub fn norm_name(prefix: &str, raw: &str) -> String {
    if raw.starts_with(prefix) {
        raw.to_string()
    } else {
        format!("{prefix}{raw}")
    }
}

/// ALLOWED_MOUNT_ROOTS: корни через ':'.
pub fn split_roots(raw: &str) -> Vec<PathBuf> {
    raw.split(':')
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// SECRET_PATTERNS: глоб-имена через пробел.
pub fn split_patterns(raw: &str) -> Vec<String> {
    raw.split_whitespace().map(str::to_string).collect()
}

/// Грубые значения конфига (ещё без типов), заполняются по слоям.
#[derive(Default)]
struct Raw {
    tart_bin: Option<String>,
    vm_name_prefix: Option<String>,
    default_image: Option<String>,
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
    state_dir: Option<String>,
}

impl Raw {
    fn set_by_key(&mut self, key: &str, val: String) {
        match key {
            "TART_BIN" => self.tart_bin = Some(val),
            "VM_NAME_PREFIX" => self.vm_name_prefix = Some(val),
            "DEFAULT_IMAGE" => self.default_image = Some(val),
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
            "SANDBOX_STATE_DIR" => self.state_dir = Some(val),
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
            "VM_NAME_PREFIX",
            "DEFAULT_IMAGE",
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
            "SANDBOX_STATE_DIR",
        ];
        for k in KEYS {
            if let Some(v) = getenv(k) {
                self.set_by_key(k, v);
            }
        }
    }

    fn resolve(self) -> Result<Config> {
        let v = |o: &Option<String>, d: &str| o.clone().unwrap_or_else(|| d.to_string());
        let home = env::var("HOME").unwrap_or_default();
        let roots_raw = v(&self.allowed_mount_roots, &format!("{home}/Dev"));
        let policy = match self.secret_policy.as_deref().unwrap_or(DEF_SECRET_POLICY) {
            "deny" => SecretPolicy::Deny,
            "warn" => SecretPolicy::Warn,
            other => bail!("SECRET_POLICY='{other}': допустимо deny|warn"),
        };
        let ip_wait_str = self
            .ip_wait_seconds
            .clone()
            .unwrap_or_else(|| DEF_IP_WAIT_SECONDS.to_string());
        let ip_wait = ip_wait_str
            .parse()
            .map_err(|_| anyhow::anyhow!("IP_WAIT_SECONDS='{ip_wait_str}': не число"))?;
        let depth_str = self
            .secret_scan_depth
            .clone()
            .unwrap_or_else(|| DEF_SECRET_SCAN_DEPTH.to_string());
        let depth = depth_str
            .parse()
            .map_err(|_| anyhow::anyhow!("SECRET_SCAN_DEPTH='{depth_str}': не число"))?;
        Ok(Config {
            tart_bin: v(&self.tart_bin, DEF_TART_BIN),
            vm_name_prefix: v(&self.vm_name_prefix, DEF_VM_NAME_PREFIX),
            default_image: v(&self.default_image, DEF_IMAGE),
            default_os: v(&self.default_os, DEF_OS),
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
            state_dir: PathBuf::from(v(&self.state_dir, &format!("{home}/.tart-sandbox"))),
        })
    }
}

/// Загрузка конфига: SANDBOX_CONFIG (sh) → config.toml → ./config.sh → дефолты → env.
pub fn load() -> Result<Config> {
    let getenv = |k: &str| env::var(k).ok().filter(|v| !v.is_empty());
    let home = getenv("HOME").unwrap_or_default();
    let mut raw = Raw::default();

    if let Some(p) = getenv("SANDBOX_CONFIG") {
        let src = fs::read_to_string(&p).with_context(|| format!("не читаю SANDBOX_CONFIG={p}"))?;
        raw.apply_map(&parse_sh(&src, &home));
    } else {
        let mut applied = false;
        let toml_path = Path::new(&home).join(".config/tartctl/config.toml");
        if toml_path.is_file() {
            raw.apply_map(&read_toml(&toml_path)?);
            applied = true;
        }
        // Совместимость с bash-версией: config.sh в текущем каталоге.
        if !applied && Path::new("config.sh").is_file() {
            let src = fs::read_to_string("config.sh").context("не читаю config.sh")?;
            raw.apply_map(&parse_sh(&src, &home));
        }
    }

    raw.apply_env(&getenv);
    raw.resolve()
}

/// Парсер config.sh: строки KEY="value" / KEY=value / KEY='value', $HOME раскрывается.
pub fn parse_sh(src: &str, home: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in src.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        out.insert(k.to_string(), expand_home(&unquote(v.trim()), home));
    }
    out
}

/// Снятие внешних кавычек ("..." или '...'); остаток после закрывающей игнорируется.
fn unquote(v: &str) -> String {
    let b = v.as_bytes();
    if !b.is_empty() && (b[0] == b'"' || b[0] == b'\'') {
        let q = b[0] as char;
        if let Some(end) = v[1..].find(q) {
            return v[1..1 + end].to_string();
        }
    }
    v.to_string()
}

/// Минимальное раскрытие переменных из config.sh: $HOME и ${HOME}.
fn expand_home(v: &str, home: &str) -> String {
    v.replace("${HOME}", home).replace("$HOME", home)
}

fn read_toml(p: &Path) -> Result<BTreeMap<String, String>> {
    let src = fs::read_to_string(p).with_context(|| format!("не читаю {}", p.display()))?;
    let doc: BTreeMap<String, toml::Value> =
        toml::from_str(&src).with_context(|| format!("не парсится TOML: {}", p.display()))?;
    let mut out = BTreeMap::new();
    for (k, val) in doc {
        let mut key = k.to_uppercase();
        if key == "STATE_DIR" {
            key = "SANDBOX_STATE_DIR".to_string();
        }
        if let Some(s) = value_to_string(val) {
            out.insert(key, s);
        }
    }
    Ok(out)
}

fn value_to_string(v: toml::Value) -> Option<String> {
    match v {
        toml::Value::String(s) => Some(s),
        toml::Value::Integer(i) => Some(i.to_string()),
        toml::Value::Float(f) => Some(f.to_string()),
        toml::Value::Boolean(b) => Some(b.to_string()),
        toml::Value::Datetime(d) => Some(d.to_string()),
        // Массивы корней/шаблонов склеиваем тем же разделителем, что и в sh-формате.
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
    fn parse_sh_quotes_and_home() {
        let src = r#"
# комментарий
DEFAULT_IMAGE="ghcr.io/x/y:latest"
VM_NAME_PREFIX='sb-'
DEFAULT_CPU=6
ALLOWED_MOUNT_ROOTS="$HOME/Dev:/opt/work"   # комментарий в конце
SECRET_POLICY="warn"
"#;
        let m = parse_sh(src, "/Users/u");
        assert_eq!(m["DEFAULT_IMAGE"], "ghcr.io/x/y:latest");
        assert_eq!(m["VM_NAME_PREFIX"], "sb-");
        assert_eq!(m["DEFAULT_CPU"], "6");
        assert_eq!(m["ALLOWED_MOUNT_ROOTS"], "/Users/u/Dev:/opt/work");
        assert_eq!(m["SECRET_POLICY"], "warn");
    }

    #[test]
    fn defaults_and_env_precedence() {
        let mut raw = Raw::default();
        raw.set_by_key("ALLOWED_MOUNT_ROOTS", "/Users/u/Dev".to_string()); // как из config.toml
        let getenv = |k: &str| (k == "ALLOWED_MOUNT_ROOTS").then(|| "/data".to_string());
        raw.apply_env(&getenv); // env поверх всего
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.allowed_mount_roots_raw, "/data");
        assert_eq!(cfg.tart_bin, "tart");
        assert_eq!(cfg.vm_name_prefix, "sandbox-");
        assert_eq!(
            cfg.default_image,
            "ghcr.io/cirruslabs/macos-tahoe-base:latest"
        );
        assert_eq!(cfg.secret_policy, SecretPolicy::Deny);
        assert_eq!(cfg.secret_scan_depth, 4);
        assert_eq!(cfg.ip_wait_seconds, 180);
    }

    #[test]
    fn norm_name_and_roots() {
        assert_eq!(norm_name("sandbox-", "dev"), "sandbox-dev");
        assert_eq!(norm_name("sandbox-", "sandbox-dev"), "sandbox-dev");
        assert_eq!(split_roots("/a:/b:").len(), 2);
        assert_eq!(split_patterns(".env *.pem id_rsa*").len(), 3);
    }

    #[test]
    fn bad_policy_is_error() {
        let mut raw = Raw::default();
        raw.set_by_key("SECRET_POLICY", "whatever".to_string());
        assert!(raw.resolve().is_err());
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
}
