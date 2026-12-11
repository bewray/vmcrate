//! Locale resolution and message catalogs — Symfony-style translations.
//!
//! Messages live in per-locale catalogs and are addressed by dotted keys
//! (`init.done_next`); parameters are `%placeholder%` tokens substituted by
//! [`t_params`]. Unknown keys fall back to English, then to a visible
//! `<missing translation>` marker — a missing entry must never print garbage.
//!
//! Resolution (strongest wins): the `VMCRATE_LOCALE` environment variable and
//! the `locale` config key, else the system `LANG` (`ru*` → Russian,
//! everything else → English). The value is fixed once at startup by
//! [`init`]; `t` never re-resolves, so output within one run is consistent.

use std::sync::OnceLock;

/// Supported interface languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    /// English — the default and the fallback catalog.
    #[default]
    En,
    /// Russian.
    Ru,
}

impl Locale {
    /// Parse a locale tag: `en`/`ru` (case-insensitive, a `_%REGION` suffix
    /// is allowed, e.g. `ru_RU`).
    pub fn parse(value: &str) -> Option<Self> {
        let tag = value.split(['.', '@', '_']).next()?.to_ascii_lowercase();
        match tag.as_str() {
            "en" => Some(Self::En),
            "ru" => Some(Self::Ru),
            _ => None,
        }
    }

    /// The system default derived from the `LANG` value (`ru*` → Russian,
    /// unset or unknown → English). `config::load` passes `env::var("LANG")`.
    pub fn from_lang(lang: Option<&str>) -> Self {
        lang.and_then(Self::parse).unwrap_or(Self::En)
    }

    /// Canonical spelling for logs and error messages.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ru => "ru",
        }
    }
}

static LOCALE: OnceLock<Locale> = OnceLock::new();

/// Fix the locale for this process (called once after the config is loaded;
/// a second call is a no-op, like the logging init).
pub fn init(locale: Locale) {
    let _ = LOCALE.set(locale);
}

/// The active locale (English until [`init`] ran — unit tests stay English).
pub fn current() -> Locale {
    *LOCALE.get().unwrap_or(&Locale::En)
}

/// Translate a message key in the active locale.
pub fn t(key: &str) -> String {
    t_params(key, &[])
}

/// Translate a message key and substitute `%placeholder%` tokens.
pub fn t_params(key: &str, params: &[(&str, &str)]) -> String {
    let raw = lookup(current(), key)
        .or_else(|| lookup(Locale::En, key))
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("<missing translation: {key}>"));
    substitute(&raw, params)
}

fn substitute(msg: &str, params: &[(&str, &str)]) -> String {
    let mut out = msg.to_string();
    for (name, value) in params {
        out = out.replace(&format!("%{name}%"), value);
    }
    out
}

/// The catalog. `match` over `(locale, key)` keeps every entry in one place;
/// a missing pair falls through to the English catalog via [`t_params`].
fn lookup(locale: Locale, key: &str) -> Option<&'static str> {
    match (locale, key) {
        // — init —
        (Locale::En, "init.backend_version") => Some("backend %backend%: %version%"),
        (Locale::Ru, "init.backend_version") => Some("бэкенд %backend%: %version%"),
        (Locale::En, "init.key_generated") => Some("SSH key generated: %path%"),
        (Locale::Ru, "init.key_generated") => Some("SSH-ключ создан: %path%"),
        (Locale::En, "init.key_exists") => Some("SSH key already exists: %path%"),
        (Locale::Ru, "init.key_exists") => Some("SSH-ключ уже существует: %path%"),
        (Locale::En, "init.mount_whitelist") => Some("mount whitelist: %roots%"),
        (Locale::Ru, "init.mount_whitelist") => Some("белый список маунтов: %roots%"),
        (Locale::En, "init.done_next") => Some(
            "done. Next: vmcrate create <name> && vmcrate start <name> && vmcrate keyinstall <name>",
        ),
        (Locale::Ru, "init.done_next") => Some(
            "готово. Далее: vmcrate create <name> && vmcrate start <name> && vmcrate keyinstall <name>",
        ),

        // — create —
        (Locale::En, "create.rosetta_warn") => {
            Some("--rosetta only makes sense for Linux guests (--os linux) — the flag is ignored")
        }
        (Locale::Ru, "create.rosetta_warn") => {
            Some("--rosetta имеет смысл только для Linux-гостей (--os linux) — флаг проигнорирован")
        }
        (Locale::En, "create.pulling") => {
            Some("pulling the base image %image% (the first pull may take a while)...")
        }
        (Locale::Ru, "create.pulling") => {
            Some("тяну базовый образ %image% (первая загрузка может занять время)...")
        }
        (Locale::En, "create.vm_exists") => Some("VM '%name%' already exists (see tart list)"),
        (Locale::Ru, "create.vm_exists") => Some("VM '%name%' уже существует (см. tart list)"),
        (Locale::En, "create.disk_warn") => Some(
            "cannot set the disk size to %disk%GB for '%name%': %error% — the VM keeps the base image size",
        ),
        (Locale::Ru, "create.disk_warn") => Some(
            "не удалось задать диск %disk%GB для '%name%': %error% — VM остаётся с размером базового образа",
        ),
        (Locale::En, "create.done") => Some(
            "VM '%name%' created from '%image%' (os=%os%, cpu=%cpu%, mem=%mem%MB, disk=%disk%GB)",
        ),
        (Locale::Ru, "create.done") => Some(
            "VM '%name%' создана из '%image%' (os=%os%, cpu=%cpu%, mem=%mem%MB, disk=%disk%GB)",
        ),
        (Locale::En, "create.next_hint") => Some(
            "next: vmcrate start %name%   # add mounts with: vmcrate mount %name% add <folder>",
        ),
        (Locale::Ru, "create.next_hint") => Some(
            "далее: vmcrate start %name%   # маунты добавляются: vmcrate mount %name% add <folder>",
        ),
        (Locale::En, "create.prefix_note") => {
            Some("creating VM '%name%' (short name '%raw%' + the '%prefix%' prefix)")
        }
        (Locale::Ru, "create.prefix_note") => {
            Some("создаю VM '%name%' (короткое имя '%raw%' + префикс '%prefix%')")
        }
        (Locale::En, "create.base_kept") => Some(
            "the base image '%image%' is kept — 'vmcrate rm %name%' removes only this clone (tart clones are independent copies)",
        ),
        (Locale::Ru, "create.base_kept") => Some(
            "базовый образ '%image%' остаётся на месте — 'vmcrate rm %name%' удаляет только этот клон (клоны tart независимы)",
        ),

        // — up —
        (Locale::En, "start.syncing_sanitized") => Some("syncing the sanitized mount '%alias%'..."),
        (Locale::Ru, "start.syncing_sanitized") => {
            Some("синхронизирую sanitized-маунт '%alias%'...")
        }
        (Locale::En, "start.already_running") => Some(
            "VM '%name%' is already running — use `vmcrate restart %name%` or `vmcrate ssh %name%`",
        ),
        (Locale::Ru, "start.already_running") => Some(
            "VM '%name%' уже запущена — используйте `vmcrate restart %name%` или `vmcrate ssh %name%`",
        ),
        (Locale::En, "start.starting") => Some("starting: %command%"),
        (Locale::Ru, "start.starting") => Some("запускаю: %command%"),
        (Locale::En, "start.waiting_for_ip") => Some("waiting for an IP (up to %seconds%s)..."),
        (Locale::Ru, "start.waiting_for_ip") => Some("жду IP (до %seconds%s)..."),
        (Locale::En, "start.no_ip") => Some("no IP received — check the log: %path%"),
        (Locale::Ru, "start.no_ip") => Some("IP не получен — смотрите лог: %path%"),
        (Locale::En, "start.running_with_ip") => Some("VM '%name%' is running, IP: %ip%"),
        (Locale::Ru, "start.running_with_ip") => Some("VM '%name%' запущена, IP: %ip%"),
        (Locale::En, "start.ssh_config_updated") => Some("updated %path%: Host %name%"),
        (Locale::Ru, "start.ssh_config_updated") => Some("обновлён %path%: Host %name%"),
        (Locale::En, "ssh_config.warn") => Some("cannot update ~/.ssh/config: %error%"),
        (Locale::Ru, "ssh_config.warn") => Some("не удалось обновить ~/.ssh/config: %error%"),
        (Locale::En, "start.key_not_installed") => {
            Some("Next step: install the sandbox SSH key with: vmcrate keyinstall %name%")
        }
        (Locale::Ru, "start.key_not_installed") => {
            Some("Далее установите SSH-ключ песочницы: vmcrate keyinstall %name%")
        }

        // — lifecycle —
        (Locale::En, "stop.starting") => Some("stopping %name%..."),
        (Locale::Ru, "stop.starting") => Some("останавливаю %name%..."),
        (Locale::En, "stop.done") => Some("stopped"),
        (Locale::Ru, "stop.done") => Some("остановлена"),
        (Locale::En, "rm.confirm") => Some("Delete the VM %name% along with its disk? [y/N] "),
        (Locale::Ru, "rm.confirm") => Some("Удалить VM %name% вместе с диском? [y/N] "),
        (Locale::En, "rm.cancelled") => Some("cancelled"),
        (Locale::Ru, "rm.cancelled") => Some("отменено"),
        (Locale::En, "rm.done") => Some("VM '%name%' deleted"),
        (Locale::Ru, "rm.done") => Some("VM '%name%' удалена"),
        (Locale::En, "rm.dependents") => Some(
            "note: '%name%' is the base image of: %names% — existing clones keep working (independent copies), but new clones will need this image",
        ),
        (Locale::Ru, "rm.dependents") => Some(
            "внимание: '%name%' — базовый образ для: %names% — существующие клоны продолжат работать (независимые копии), но новые клоны потребуют наличия этого образа",
        ),

        // — keyinstall —
        (Locale::En, "keyinstall.no_key") => Some("no SSH key. Run: vmcrate init"),
        (Locale::Ru, "keyinstall.no_key") => Some("нет SSH-ключа. Выполните: vmcrate init"),
        (Locale::En, "keyinstall.starting") => Some("installing the SSH key into %name%..."),
        (Locale::Ru, "keyinstall.starting") => Some("устанавливаю SSH-ключ в %name%..."),
        (Locale::En, "keyinstall.done") => Some("done. Verify with: vmcrate exec %name% 'echo ok'"),
        (Locale::Ru, "keyinstall.done") => Some("готово. Проверка: vmcrate exec %name% 'echo ok'"),

        // — restart —
        (Locale::En, "restart.restarting") => Some("restarting %name%..."),
        (Locale::Ru, "restart.restarting") => Some("перезапускаю %name%..."),
        (Locale::En, "restart.already_gui") => {
            Some("VM '%name%' is already running with graphics — the window is open")
        }
        (Locale::Ru, "restart.already_gui") => {
            Some("VM '%name%' уже запущена с графикой — окно открыто")
        }
        (Locale::En, "restart.already_headless") => Some("VM '%name%' is already running headless"),
        (Locale::Ru, "restart.already_headless") => {
            Some("VM '%name%' уже запущена в headless-режиме")
        }

        // — logs —
        (Locale::En, "logs.no_file") => {
            Some("no run log for '%name%' yet — has the VM been started?")
        }
        (Locale::Ru, "logs.no_file") => Some("лога запуска для '%name%' ещё нет — VM запускалась?"),

        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substitution_replaces_named_placeholders() {
        let out = t_params(
            "start.running_with_ip",
            &[("name", "sandbox-dev"), ("ip", "192.168.64.2")],
        );
        assert_eq!(out, "VM 'sandbox-dev' is running, IP: 192.168.64.2");
    }

    #[test]
    fn russian_catalog_translates_and_english_falls_back() {
        assert_eq!(lookup(Locale::Ru, "stop.done"), Some("остановлена"));
        assert_eq!(lookup(Locale::En, "stop.done"), Some("stopped"));
        // every key must exist in BOTH locales — a missing entry silently
        // degrades to English, which is exactly the gap this test guards
        for key in ALL_KEYS {
            assert!(lookup(Locale::En, key).is_some(), "en: {key}");
            assert!(lookup(Locale::Ru, key).is_some(), "ru: {key}");
        }
    }

    /// The full catalog key list, in catalog order.
    const ALL_KEYS: &[&str] = &[
        "init.backend_version",
        "init.key_generated",
        "init.key_exists",
        "init.mount_whitelist",
        "init.done_next",
        "create.rosetta_warn",
        "create.pulling",
        "create.vm_exists",
        "create.disk_warn",
        "create.done",
        "create.next_hint",
        "create.prefix_note",
        "create.base_kept",
        "start.syncing_sanitized",
        "start.already_running",
        "start.starting",
        "start.waiting_for_ip",
        "start.no_ip",
        "start.running_with_ip",
        "start.ssh_config_updated",
        "ssh_config.warn",
        "start.key_not_installed",
        "stop.starting",
        "stop.done",
        "restart.restarting",
        "restart.already_gui",
        "restart.already_headless",
        "rm.confirm",
        "rm.cancelled",
        "rm.done",
        "rm.dependents",
        "keyinstall.no_key",
        "keyinstall.starting",
        "keyinstall.done",
        "logs.no_file",
    ];

    #[test]
    fn missing_keys_are_visible_not_garbage() {
        assert_eq!(t("no.such.key"), "<missing translation: no.such.key>");
        // a parameter without a %token% in the message is simply unused
        assert_eq!(t_params("stop.done", &[("name", "x")]), "stopped");
    }

    #[test]
    fn locale_parsing_accepts_region_suffixes_and_case() {
        assert_eq!(Locale::parse("ru"), Some(Locale::Ru));
        assert_eq!(Locale::parse("ru_RU.UTF-8"), Some(Locale::Ru));
        assert_eq!(Locale::parse("EN"), Some(Locale::En));
        assert_eq!(Locale::parse("en_US.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::parse("de"), None);
        assert_eq!(Locale::parse(""), None);
        assert_eq!(Locale::En.as_str(), "en");
    }

    #[test]
    fn system_lang_falls_back_to_english() {
        assert_eq!(Locale::from_lang(Some("ru_RU.UTF-8")), Locale::Ru);
        assert_eq!(Locale::from_lang(Some("en_US.UTF-8")), Locale::En);
        assert_eq!(Locale::from_lang(Some("de_DE")), Locale::En);
        assert_eq!(Locale::from_lang(Some("")), Locale::En);
        assert_eq!(Locale::from_lang(None), Locale::En);
    }
}
