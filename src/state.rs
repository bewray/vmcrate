//! Файлы состояния `~/.tart-sandbox` — форматы 1:1 с bash-версией:
//!   `<имя>.conf`   KEY=value
//!   `<имя>.mounts` host<TAB>алиас[<TAB>флаги]   (флаги: ro, force через запятую)
//!   `<имя>.pid`    pid процесса tart run
//!   `logs/<имя>.log`  вывод tart run
//! Существующие VM, созданные sandbox.sh, работают без миграции.

use anyhow::{Result, anyhow};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Одна запись маунта из .mounts.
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

    /// Аналог mkdir -p "$STATE_DIR" "$LOG_DIR" из load_config().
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

    pub fn read_conf(&self, name: &str) -> Result<BTreeMap<String, String>> {
        let f = self.conf_file(name);
        if !f.is_file() {
            return Err(anyhow!(
                "VM '{name}' не найдена (нет файла {}). Сначала: tartctl create {name}",
                f.display()
            ));
        }
        Ok(parse_conf(&fs::read_to_string(&f)?))
    }

    /// Аналог get_conf(): пустое значение в файле означает дефолт.
    pub fn get_conf(&self, name: &str, key: &str, default: &str) -> Result<String> {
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
        fs::write(self.conf_file(name), s)?;
        Ok(())
    }

    pub fn read_mounts(&self, name: &str) -> Vec<Mount> {
        fs::read_to_string(self.mounts_file(name))
            .map(|s| parse_mounts(&s))
            .unwrap_or_default()
    }

    /// grep -c . — количество непустых строк.
    pub fn mounts_count(&self, name: &str) -> usize {
        fs::read_to_string(self.mounts_file(name))
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    }

    /// Аналог add_mount() из sandbox.sh: перезаписывает строку этого хоста
    /// (обновление имени/флагов), новую строку добавляет в конец.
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
        write_via_tmp(&f, &join_lines(&lines))?;
        Ok(())
    }

    /// Аналог ветки remove: false — маунт не найден.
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
        write_via_tmp(&f, &join_lines(&kept))?;
        Ok(true)
    }

    pub fn write_pid(&self, name: &str, pid: u32) -> Result<()> {
        fs::write(self.pid_file(name), format!("{pid}\n"))?;
        Ok(())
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

/// Атомарная запись через "$f.tmp" + mv — как в bash-версии.
fn write_via_tmp(f: &Path, content: &str) -> Result<()> {
    let mut os = f.as_os_str().to_os_string();
    os.push(".tmp");
    let tmp = PathBuf::from(os);
    fs::write(&tmp, content)?;
    fs::rename(&tmp, f)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tartctl-{tag}-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d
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
        let st = State::new(&dir);
        st.add_mount_entry("vm", "/h/one", "first", "ro").unwrap();
        st.add_mount_entry("vm", "/h/two", "second", "").unwrap();
        st.add_mount_entry("vm", "/h/one", "renamed", "").unwrap(); // перезапись строки хоста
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
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_conf_message() {
        let dir = tmpdir("missing");
        let st = State::new(&dir);
        let err = st.read_conf("nope").unwrap_err().to_string();
        assert!(err.contains("VM 'nope' не найдена"), "{err}");
        assert!(err.contains("tartctl create nope"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
