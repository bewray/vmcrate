//! Безопасность маунтов — дословный перенос логики sandbox.sh.
//!
//! Принцип fail closed: монтируется только то, что явно разрешено белым списком
//! ALLOWED_MOUNT_ROOTS; системные зоны запрещены всегда; секреты в маунтах —
//! по политике SECRET_POLICY (deny/warn) с возможностью осознанного обхода (--force).

use crate::config::{Config, SecretPolicy};
use crate::ui;
use anyhow::{Result, anyhow};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Служебные/тяжёлые каталоги, которые не обходим (аналог find -prune).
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

/// Системные зоны-префиксы, запрещённые всегда (case "/System"* и т.п. из bash).
const SYSTEM_PREFIXES: &[&str] = &[
    "/System", "/Library", "/private", "/etc", "/usr", "/bin", "/sbin", "/var", "/opt",
];

/// .env.example/.env.sample/.env.template секретом не считаются.
const ENV_EXEMPT_SUFFIXES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

/// Аналог is_mount_allowed(): Ok — путь разрешён, Err — запрещён (warn уже напечатан).
pub fn is_mount_allowed(cfg: &Config, raw: &Path) -> Result<()> {
    // p="$(cd "$1" && pwd -P)"
    let p = match fs::canonicalize(raw) {
        Ok(p) => p,
        Err(_) => {
            return Err(anyhow!(
                "монтирование '{}' запрещено политикой безопасности",
                raw.display()
            ));
        }
    };
    let ps = p.to_string_lossy();
    let home = std::env::var("HOME").unwrap_or_default();

    // жёсткие запреты независимо от белого списка
    let system_zone = ps == "/"
        || ps == "/Users"
        || (!home.is_empty() && ps == home)
        || SYSTEM_PREFIXES.iter().any(|s| ps.starts_with(s));
    if system_zone {
        ui::warn(format!("путь '{ps}' попадает в системную зону — запрещено"));
        return Err(anyhow!(
            "монтирование '{ps}' запрещено политикой безопасности"
        ));
    }

    // разрешено только из белого списка
    for root in &cfg.allowed_mount_roots {
        let Ok(r) = fs::canonicalize(root) else {
            continue;
        };
        if !r.is_dir() {
            continue;
        }
        let rs = r.to_string_lossy();
        if ps == rs || ps.starts_with(format!("{rs}/").as_str()) {
            return Ok(());
        }
    }
    ui::warn(format!(
        "путь '{ps}' вне белого списка ALLOWED_MOUNT_ROOTS ({})",
        cfg.allowed_mount_roots_raw
    ));
    Err(anyhow!(
        "монтирование '{ps}' запрещено политикой безопасности"
    ))
}

/// Глоб-набор из SECRET_PATTERNS (имена файлов/каталогей).
fn build_globset(patterns: &[String]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for pat in patterns {
        if let Ok(g) = Glob::new(pat) {
            b.add(g);
        }
    }
    b.build().expect("глоб-шаблоны секретов")
}

/// Аналог scan_secrets(): рекурсивный поиск секретных файлов/каталогов по глоб-именам.
pub fn scan_secrets(cfg: &Config, p: &Path) -> Vec<PathBuf> {
    let gs = build_globset(&cfg.secret_patterns);
    let mut found = Vec::new();
    let mut it = WalkDir::new(p)
        .max_depth(cfg.secret_scan_depth)
        .follow_links(false)
        .into_iter();
    while let Some(entry) = it.next() {
        let Ok(e) = entry else { continue };
        let name = e.file_name().to_string_lossy();
        // prune: служебные каталоги не обходим целиком
        if e.depth() > 0 && e.file_type().is_dir() && PRUNE_DIRS.contains(&name.as_ref()) {
            it.skip_current_dir();
            continue;
        }
        if gs.is_match(name.as_ref())
            && !ENV_EXEMPT_SUFFIXES
                .iter()
                .any(|s| e.path().to_string_lossy().ends_with(s))
        {
            found.push(e.path().to_path_buf());
        }
    }
    found
}

/// Аналог check_mount_safety(): die-поведение возвращается как Err.
pub fn check_mount_safety(cfg: &Config, raw: &Path, force: bool) -> Result<()> {
    if !raw.is_dir() {
        return Err(anyhow!(
            "путь для монтирования не существует или не каталог: {}",
            raw.display()
        ));
    }
    // системные зоны запрещены всегда — force тут не помощник
    is_mount_allowed(cfg, raw)?;

    let findings = scan_secrets(cfg, raw);
    if !findings.is_empty() {
        let mut list = String::new();
        for f in &findings {
            // sed "s|^$p/||;s|^|    - |"
            let rel = f.strip_prefix(raw).unwrap_or(f);
            list.push_str(&format!("    - {}\n", rel.display()));
        }
        if force || cfg.secret_policy == SecretPolicy::Warn {
            ui::warn(format!(
                "в '{}' найдены секреты — ИИ внутри VM получит к ним доступ!",
                raw.display()
            ));
            eprint!("{list}");
        } else {
            return Err(anyhow!(
                "в '{}' найдены секретные файлы/каталоги — монтирование запрещено:\n{}\n  Варианты: убери секреты из папки; 'mount add ... --force' (осознанный риск);\n  SECRET_POLICY=warn или свой SECRET_PATTERNS в config.sh",
                raw.display(),
                list
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::split_patterns;

    fn test_cfg(roots: &[&str], policy: SecretPolicy) -> Config {
        let home = std::env::temp_dir().join(format!("tartctl-home-{}", std::process::id()));
        Config {
            tart_bin: "tart".into(),
            vm_name_prefix: "sandbox-".into(),
            default_image: String::new(),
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
            state_dir: home,
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        // ВАЖНО: не std::env::temp_dir() — на macOS это /var/folders →
        // канонизируется в /private/var и попадает в системную зону.
        // Тестовые каталоги живут в ~/Dev/.tartctl-sec-* (вне системных зон).
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let d = PathBuf::from(base)
            .join("Dev")
            .join(format!(".tartctl-sec-{tag}-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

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
                "должен запрещать: {p}"
            );
        }
        if let Ok(home) = std::env::var("HOME") {
            assert!(is_mount_allowed(&cfg, Path::new(&home)).is_err());
        }
    }

    #[test]
    fn whitelist_rules() {
        let root = tmpdir("root");
        let inner = root.join("proj");
        fs::create_dir_all(&inner).unwrap();
        let cfg = test_cfg(&[&root.to_string_lossy()], SecretPolicy::Deny);
        assert!(
            is_mount_allowed(&cfg, &inner).is_ok(),
            "внутри белого списка"
        );
        assert!(is_mount_allowed(&cfg, &root).is_ok(), "сам корень разрешён");
        assert!(
            is_mount_allowed(&cfg, Path::new("/Users/nobody/else")).is_err(),
            "вне списка"
        );
        // хитрый путь не должен проходить по префиксу "/opt"
        assert!(is_mount_allowed(&cfg, Path::new("/optfoo")).is_err());
        let _ = fs::remove_dir_all(&root);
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
        fs::write(root.join("proj/node_modules/pkg/key.pem"), "x").unwrap();
        fs::write(root.join("proj/deep/a/b/c/d/.env"), "A=1").unwrap(); // глубже SECRET_SCAN_DEPTH

        let cfg = test_cfg(&[&root.to_string_lossy()], SecretPolicy::Deny);
        let found = scan_secrets(&cfg, &root.join("proj"));
        let names: Vec<String> = found
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().display().to_string())
            .collect();
        assert!(names.iter().any(|n| n.ends_with("proj/.ssh")), "{names:?}");
        assert!(
            names.iter().any(|n| n.ends_with("proj/.ssh/id_rsa")),
            "{names:?}"
        );
        assert!(names.iter().any(|n| n.ends_with("proj/.env")), "{names:?}");
        assert!(
            names.iter().any(|n| n.ends_with("proj/server.pem")),
            "{names:?}"
        );
        assert!(
            !names.iter().any(|n| n.ends_with(".env.example")),
            "исключение .env.example"
        );
        assert!(
            !names.iter().any(|n| n.contains("node_modules")),
            "prune node_modules"
        );
        assert!(!names.iter().any(|n| n.contains(".git")), "prune .git");
        assert!(
            !names.iter().any(|n| n.ends_with("deep/a/b/c/d/.env")),
            "глубина ограничена"
        );
        let _ = fs::remove_dir_all(&root);
    }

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
        assert!(err.contains("найдены секретные файлы/каталоги"), "{err}");
        assert!(err.contains("mount add ... --force"), "{err}");

        assert!(
            check_mount_safety(&deny, &proj, true).is_ok(),
            "force обходит deny"
        );
        let warn = test_cfg(&[&root.to_string_lossy()], SecretPolicy::Warn);
        assert!(
            check_mount_safety(&warn, &proj, false).is_ok(),
            "warn пропускает"
        );

        // не-каталог и системная зона
        assert!(check_mount_safety(&deny, &root.join("нет-такого"), false).is_err());
        assert!(
            check_mount_safety(&deny, Path::new("/etc"), true).is_err(),
            "force не спасает"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
