//! `create` — клон базового образа в новую VM + первичные маунты.

use crate::ctx::Ctx;
use crate::security;
use crate::state::Mount;
use crate::tart;
use crate::ui;
use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Default)]
pub struct Opts {
    pub name: Option<String>,
    pub image: Option<String>,
    pub os: Option<String>,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub cpu: Option<String>,
    pub memory: Option<String>,
    pub mounts: Vec<String>,
}

/// Спецификация маунта после разбора "ПУТЬ[:АЛИЯС][:ro]".
struct Spec {
    host: String,
    alias: String,
    flags: String,
}
pub fn run(ctx: &Ctx, o: Opts) -> Result<i32> {
    let cfg = &ctx.cfg;
    let Some(name) = o.name else {
        bail!("укажи имя: tartctl create <имя>");
    };
    let name = ctx.norm_name(&name);
    let image = o.image.unwrap_or_else(|| cfg.default_image.clone());
    let os = o.os.unwrap_or_else(|| cfg.default_os.clone());
    let user = o.user.unwrap_or_else(|| cfg.default_ssh_user.clone());
    let pass = o.pass.unwrap_or_else(|| cfg.default_ssh_password.clone());
    let cpu = o.cpu.unwrap_or_else(|| cfg.default_cpu.clone());
    let mem = o.memory.unwrap_or_else(|| cfg.default_memory_mb.clone());
    tart::require_tart(cfg)?;

    // разбор и валидация маунтов ДО клонирования — чтобы не оставлять полудохлую VM
    let specs = parse_mount_specs(&o.mounts)?;
    for s in &specs {
        check_mount(ctx, s)?;
    }

    // если это OCI-референс и его нет локально — тянем (образы в реестре сжаты)
    if image.contains(':') && !tart::vm_exists(cfg, &image)? {
        ui::info(format!(
            "тяну базовый образ {image} (первый раз может занять время)..."
        ));
        tart::pull(cfg, &image)?;
    }

    if tart::vm_exists(cfg, &name)? {
        bail!("VM '{name}' уже существует (tart list)");
    }
    tart::clone(cfg, &image, &name)?;

    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    kv.insert("BASE_IMAGE".to_string(), image.clone());
    kv.insert("OS".to_string(), os.clone());
    kv.insert("SSH_USER".to_string(), user);
    kv.insert("SSH_PASSWORD".to_string(), pass);
    kv.insert("CPU".to_string(), cpu.clone());
    kv.insert("MEMORY_MB".to_string(), mem.clone());
    kv.insert("CREATED".to_string(), created_now());
    ctx.state.write_conf(&name, &kv)?;
    // пустой файл маунтов (bash: : >"$(mounts_file)")
    std::fs::write(ctx.state.mounts_file(&name), "")?;

    for s in &specs {
        super::mount::add_mount(ctx, &name, &s.host, Some(&s.alias), &s.flags)?;
    }

    ui::info(format!(
        "создана VM '{name}' из '{image}' (os={os}, cpu={cpu}, mem={mem}MB)"
    ));
    ui::info(format!(
        "далее: tartctl up {name}   # маунты добавить: tartctl mount {name} add <папка>"
    ));
    Ok(0)
}

/// Разбор --mount ПУТЬ[:АЛИЯС][:ro] (повторяемая опция).
fn parse_mount_specs(specs: &[String]) -> Result<Vec<Spec>> {
    let mut out = Vec::new();
    for spec in specs {
        if spec.is_empty() {
            continue;
        }
        let mut parts: Vec<&str> = spec.split(':').collect();
        let mut flags = String::new();
        if parts.last() == Some(&"ro") {
            flags = "ro".to_string();
            parts.pop();
        }
        let (host, alias) = match parts.len() {
            1 => (parts[0], ""),
            2 => (parts[0], parts[1]),
            _ => bail!("маунт '{spec}': путь с ':' не поддерживается (формат: ПУТЬ[:АЛИЯС][:ro])"),
        };
        if !Path::new(host).is_dir() {
            bail!("маунт '{host}': путь не существует или не каталог");
        }
        out.push(Spec {
            host: host.to_string(),
            alias: alias.to_string(),
            flags,
        });
    }
    Ok(out)
}

/// Проверка безопасности одного маунта (белый список + секреты, force=0 при create).
fn check_mount(ctx: &Ctx, s: &Spec) -> Result<()> {
    let mount = Mount {
        host: s.host.clone(),
        alias: s.alias.clone(),
        flags: s.flags.clone(),
    };
    security::check_mount_safety(&ctx.cfg, Path::new(&mount.host), mount.has_flag("force"))
}

/// Аналог `date '+%Y-%m-%d %H:%M:%S'` (локальное время).
fn created_now() -> String {
    jiff::Zoned::now().strftime("%Y-%m-%d %H:%M:%S").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_spec_parsing() {
        // пути обязаны существовать — создаём временные
        let dir = std::env::temp_dir().join(format!("tartctl-spec-{}", std::process::id()));
        for n in ["a", "b", "c", "d", "e"] {
            std::fs::create_dir_all(dir.join(n)).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().to_string();

        let specs = parse_mount_specs(&[
            p("a"),
            format!("{}:ali", p("b")),
            format!("{}:mnt:ro", p("c")),
        ])
        .unwrap();
        assert_eq!(specs[0].host, p("a"));
        assert!(specs[0].alias.is_empty() && specs[0].flags.is_empty());
        assert_eq!(specs[1].alias, "ali");
        assert_eq!(specs[2].alias, "mnt");
        assert_eq!(specs[2].flags, "ro");

        // только ":ro" без алиаса
        let ro = parse_mount_specs(&[format!("{}:ro", p("d"))]).unwrap();
        assert_eq!(ro[0].host, p("d"));
        assert_eq!(ro[0].flags, "ro");

        // больше двух ':' — ошибка
        assert!(parse_mount_specs(&[format!("{}:b:c", p("e"))]).is_err());
        // несуществующий путь — ошибка
        assert!(parse_mount_specs(&["/no/such/dir-xyz".to_string()]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn created_format() {
        // CREATED=2026-12-08 00:18:52 — формат идентичен `date '+%Y-%m-%d %H:%M:%S'`
        let s = created_now();
        assert_eq!(s.len(), 19, "{s}");
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[10..11], " ");
        assert_eq!(&s[13..14], ":");
    }
}
