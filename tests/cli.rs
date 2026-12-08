//! Интеграционные тесты tartctl против подменного `tart` (шим на bash).
//!
//! Проверяется полный цикл create → up → list → stop → destroy, политики
//! безопасности (deny/warn/force), системные зоны, gui/headless-переключение.
//! Реальный tart не запускается — все вызовы уходят в шим по TART_BIN.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Env {
    tmp: PathBuf,
    shim: PathBuf,
    /// Уникальное имя VM на тест — чтобы параллельные тесты не видели
    /// чужие процессы в ps (vm_run_mode матчит по имени).
    vm: String,
}

/// Подменный tart: пишет вызовы в calls.log, держит состояние VM в файлах.
const SHIM: &str = r#"#!/bin/bash
# Подменный tart для интеграционных тестов tartctl.
FAKE="${TARTCTL_FAKE_DIR:?}"
LOG="$FAKE/calls.log"
printf '%s\n' "$*" >> "$LOG"
cmd="$1"; shift 2>/dev/null
names="$FAKE/names"
state_of() { if [ -f "$FAKE/state.$1" ]; then cat "$FAKE/state.$1"; else echo stopped; fi; }
case "$cmd" in
  --version|-v) echo "tart 2.42-fake"; exit 0 ;;
  list)
    if [ "${1:-}" = "--quiet" ]; then [ -f "$names" ] && cat "$names"; exit 0; fi
    echo "Source Name Disk Size Accessed State"
    [ -f "$names" ] || exit 0
    while IFS= read -r n; do
      [ -n "$n" ] || continue
      printf 'local  %s  4  4096MB  60GB  %s\n' "$n" "$(state_of "$n")"
    done < "$names"
    exit 0 ;;
  ip)
    s=$(state_of "$1"); [ "$s" = "running" ] && echo "192.168.64.2"
    exit 0 ;;
  pull) exit 0 ;;
  clone) echo "$2" >> "$names"; echo stopped > "$FAKE/state.$2"; exit 0 ;;
  set) exit 0 ;;
  run)
    last=""; for a in "$@"; do last="$a"; done
    n="$last"
    echo running > "$FAKE/state.$n"
    flags="gui"
    for a in "$@"; do [ "$a" = "--no-graphics" ] && flags="--no-graphics"; done
    nohup "$FAKE/tart run/runner" "$flags" 20 "$n" >/dev/null 2>&1 &
    exit 0 ;;
  stop)
    echo stopped > "$FAKE/state.$1"
    pkill -f "$FAKE/tart run/runner" 2>/dev/null
    exit 0 ;;
  delete)
    if [ -f "$names" ]; then
      grep -v "^$1$" "$names" > "$names.tmp" 2>/dev/null
      mv "$names.tmp" "$names"
    fi
    rm -f "$FAKE/state.$1"
    exit 0 ;;
  *) echo "fake tart: unknown command: $cmd" >&2; exit 1 ;;
esac
"#;

/// «Живой процесс tart run»: cmdline обязан содержать "tart run" и кончаться
/// именем VM — так vm_run_mode находит режим по ps, как в bash-версии.
const RUNNER: &str =
    "#!/bin/bash\n# args: <флаг-режима> <секунды> <имя>; держим процесс живым\nsleep \"$2\"\n";

fn setup(tag: &str) -> Env {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    // ВАЖНО: не std::env::temp_dir() — на macOS это /var/folders →
    // /private/var → системная зона, монтировать такое нельзя по политике.
    let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let tmp = PathBuf::from(base)
        .join("Dev")
        .join(format!(".tartctl-test-{}-{tag}-{n}", std::process::id()));
    fs::create_dir_all(tmp.join("home")).unwrap();
    fs::create_dir_all(tmp.join("state")).unwrap();
    let fake = tmp.join("fake");
    fs::create_dir_all(fake.join("tart run")).unwrap();
    let fakebin = tmp.join("fakebin");
    fs::create_dir_all(&fakebin).unwrap();
    // ssh всегда «ключ не установлен» — детерминированно и без реальной сети
    let ssh = fakebin.join("ssh");
    fs::write(&ssh, "#!/bin/bash\nexit 1\n").unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    let shim = fake.join("tart");
    fs::write(&shim, SHIM).unwrap();
    fs::write(fake.join("tart run/runner"), RUNNER).unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(
        fake.join("tart run/runner"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let vm = format!("sandbox-dev{n}");
    Env { tmp, shim, vm }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.kill_runners();
        let _ = fs::remove_dir_all(&self.tmp);
    }
}

impl Env {
    fn state_dir(&self) -> PathBuf {
        self.tmp.join("state")
    }

    /// Запуск tartctl с окружением, изолированным на этот тест.
    fn run(&self, args: &[&str], extra: &[(&str, &str)]) -> Output {
        self.run_with(args, extra, None)
    }

    fn run_with(&self, args: &[&str], extra: &[(&str, &str)], stdin: Option<Stdio>) -> Output {
        self.run_with_stdin(args, extra, stdin, None)
    }

    /// Вариант с текстом на stdin (подтверждение destroy).
    fn run_stdin_text(&self, args: &[&str], input: &str) -> Output {
        self.run_with_stdin(args, &[], None, Some(input.to_string()))
    }

    fn run_with_stdin(
        &self,
        args: &[&str],
        extra: &[(&str, &str)],
        stdin: Option<Stdio>,
        text: Option<String>,
    ) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tartctl"));
        cmd.args(args)
            .env("HOME", self.tmp.join("home"))
            .env("SANDBOX_STATE_DIR", self.state_dir())
            .env("TART_BIN", &self.shim)
            .env("TARTCTL_FAKE_DIR", self.tmp.join("fake"))
            .env("ALLOWED_MOUNT_ROOTS", &self.tmp)
            .env("IP_WAIT_SECONDS", "10")
            // fakebin вперёд: подменяем ssh (и не трогаем остальное)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.tmp.join("fakebin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            );
        for (k, v) in extra {
            cmd.env(k, v);
        }
        match (text, stdin) {
            (Some(t), _) => {
                // подаём текст через временный файл — надёжнее, чем piped
                let f = self.tmp.join("stdin.txt");
                fs::write(&f, t).unwrap();
                cmd.stdin(std::fs::File::open(&f).unwrap());
            }
            (None, Some(s)) => {
                cmd.stdin(s);
            }
            (None, None) => {
                cmd.stdin(Stdio::null());
            }
        }
        cmd.output().expect("запуск tartctl")
    }

    fn calls_log(&self) -> String {
        fs::read_to_string(self.tmp.join("fake/calls.log")).unwrap_or_default()
    }

    fn run_lines(&self) -> Vec<String> {
        self.calls_log()
            .lines()
            .filter(|l| l.starts_with("run "))
            .map(str::to_string)
            .collect()
    }

    /// Убить «запущенные» подменные VM этого теста.
    fn kill_runners(&self) {
        let _ = Command::new("pkill")
            .arg("-f")
            .arg(format!(
                "{}/tart run/runner",
                self.tmp.join("fake").display()
            ))
            .output();
    }

    fn project(&self, tag: &str, files: &[(&str, &str)]) -> PathBuf {
        let p = self.tmp.join(tag);
        fs::create_dir_all(&p).unwrap();
        for (name, content) in files {
            let f = p.join(name);
            if let Some(parent) = f.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&f, content).unwrap();
        }
        p
    }

    fn mounts_file(&self, vm: &str) -> PathBuf {
        self.state_dir().join(format!("{vm}.mounts"))
    }
}

fn out_str(o: &Output) -> String {
    format!(
        "exit={}\n--stdout--\n{}--stderr--\n{}",
        o.status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".into()),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn assert_success(o: &Output, ctx: &str) {
    assert!(o.status.success(), "{ctx} должен пройти:\n{}", out_str(o));
}

fn assert_fail(o: &Output, ctx: &str) {
    assert!(!o.status.success(), "{ctx} должен упасть:\n{}", out_str(o));
}

#[test]
fn full_cycle_create_up_list_stop_destroy() {
    let env = setup("cycle");
    let proj = env.project("proj", &[("main.rs", "fn main() {}\n")]);

    let create = env.run(
        &[
            "create",
            env.vm.as_str(),
            "--mount",
            &format!("{}:work", proj.display()),
        ],
        &[],
    );
    assert_success(&create, "create");
    let conf = fs::read_to_string(env.state_dir().join(format!("{}.conf", env.vm))).unwrap();
    assert!(
        conf.contains("BASE_IMAGE=ghcr.io/cirruslabs/macos-tahoe-base:latest"),
        "{conf}"
    );
    assert!(
        conf.contains("OS=macos") && conf.contains("CPU=4") && conf.contains("MEMORY_MB=4096"),
        "{conf}"
    );
    assert!(conf.contains("CREATED="), "{conf}");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert_eq!(mounts, format!("{}\twork\n", proj.display()), "{mounts}");
    assert!(
        env.calls_log()
            .lines()
            .any(|l| l.starts_with("clone ghcr.io/")),
        "нет clone"
    );

    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "up");
    let up_out = String::from_utf8_lossy(&up.stdout);
    assert!(up_out.contains("запущена, IP: 192.168.64.2"), "{up_out}");
    assert!(
        env.state_dir().join(format!("{}.pid", env.vm)).is_file(),
        "pid-файл"
    );
    let log = env.calls_log();
    assert!(
        log.contains(&format!("set {} --cpu 4 --memory 4096", env.vm)),
        "{log}"
    );
    let run_line = env.run_lines().last().unwrap().clone();
    assert!(run_line.contains("--no-graphics"), "{run_line}");
    assert!(
        run_line.contains(&format!("--dir=work:{}", proj.display())),
        "{run_line}"
    );
    assert!(run_line.ends_with(&format!(" {}", env.vm)), "{run_line}");

    let list = env.run(&["list"], &[]);
    assert_success(&list, "list");
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.contains("NAME"), "{list_out}");
    assert!(list_out.contains(&env.vm), "{list_out}");
    assert!(list_out.contains("RUNNING"), "{list_out}");
    assert!(list_out.contains("192.168.64.2"), "{list_out}");

    let stop = env.run(&["stop", env.vm.as_str()], &[]);
    assert_success(&stop, "stop");
    assert!(String::from_utf8_lossy(&stop.stdout).contains("остановлена"));
    assert!(
        !env.state_dir().join(format!("{}.pid", env.vm)).exists(),
        "pid удалён"
    );

    let destroy = env.run(&["destroy", env.vm.as_str(), "-f"], &[]);
    assert_success(&destroy, "destroy -f");
    assert!(String::from_utf8_lossy(&destroy.stdout).contains("удалена"));
    assert!(
        !env.state_dir().join(format!("{}.conf", env.vm)).exists(),
        "conf удалён"
    );
    assert!(
        !env.state_dir().join(format!("{}.mounts", env.vm)).exists(),
        "mounts удалён"
    );
    assert!(
        !env.state_dir().join(format!("{}.pid", env.vm)).exists(),
        "pid удалён"
    );
    env.kill_runners();
}

#[test]
fn secrets_policy_deny_blocks_mount() {
    let env = setup("deny");
    let proj = env.project(
        "leaky",
        &[(".env", "TOKEN=secret\n"), ("code.py", "print(1)\n")],
    );
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &["mount", env.vm.as_str(), "add", proj.to_str().unwrap()],
        &[],
    );
    assert_fail(&add, "mount add с секретом");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("найдены секретные файлы/каталоги"), "{err}");
    assert!(err.contains("    - .env"), "{err}");
    assert!(err.contains("--force"), "{err}");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap_or_default();
    assert!(mounts.trim().is_empty(), "{mounts}");
    env.kill_runners();
}

#[test]
fn secrets_policy_force_overrides() {
    let env = setup("force");
    let proj = env.project("leaky", &[(".env", "TOKEN=secret\n")]);
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            proj.to_str().unwrap(),
            "work",
            "--force",
        ],
        &[],
    );
    assert_success(&add, "mount add --force");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("ВНИМАНИЕ"), "{err}");
    assert!(err.contains("получит к ним доступ"), "{err}");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(mounts.contains("force"), "{mounts}");
    env.kill_runners();
}

#[test]
fn secrets_policy_warn_env() {
    let env = setup("warn");
    let proj = env.project("leaky", &[(".env", "TOKEN=secret\n")]);
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &["mount", env.vm.as_str(), "add", proj.to_str().unwrap()],
        &[("SECRET_POLICY", "warn")],
    );
    assert_success(&add, "mount add при SECRET_POLICY=warn");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("ВНИМАНИЕ"), "{err}");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(!mounts.contains("force"), "{mounts}");
    env.kill_runners();
}

#[test]
fn system_zones_always_denied() {
    let env = setup("zones");
    env.run(&["create", env.vm.as_str()], &[]);
    // /tmp на macOS канонизируется в /private/tmp — системная зона /private
    let add = env.run(&["mount", env.vm.as_str(), "add", "/tmp"], &[]);
    assert_fail(&add, "mount add /tmp");
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(err.contains("системную зону"), "{err}");
    assert!(err.contains("запрещено политикой безопасности"), "{err}");
    // даже --force не помогает
    let add_force = env.run(&["mount", env.vm.as_str(), "add", "/tmp", "--force"], &[]);
    assert_fail(&add_force, "mount add /tmp --force");
    let home = env.tmp.join("home");
    let add_home = env.run(
        &["mount", env.vm.as_str(), "add", home.to_str().unwrap()],
        &[],
    );
    assert_fail(&add_home, "mount add $HOME");
    env.kill_runners();
}

#[test]
fn up_twice_fails() {
    let env = setup("up2");
    env.run(&["create", env.vm.as_str()], &[]);
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "первый up");
    let again = env.run(&["up", env.vm.as_str()], &[]);
    assert_fail(&again, "второй up");
    assert!(String::from_utf8_lossy(&again.stderr).contains("уже запущена"));
    env.kill_runners();
}

#[test]
fn gui_headless_restart_cycle() {
    let env = setup("mode");
    env.run(&["create", env.vm.as_str()], &[]);
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_success(&up, "up headless");

    // headless → gui: рестарт без --no-graphics
    let gui = env.run(&["gui", env.vm.as_str()], &[]);
    assert_success(&gui, "gui");
    let gui_out = String::from_utf8_lossy(&gui.stdout);
    assert!(gui_out.contains("перезапускаю с графикой"), "{gui_out}");
    let run_lines = env.run_lines();
    assert!(run_lines.len() >= 2, "{run_lines:?}");
    assert!(
        !run_lines.last().unwrap().contains("--no-graphics"),
        "{run_lines:?}"
    );

    // gui → headless: рестарт с --no-graphics
    let headless = env.run(&["headless", env.vm.as_str()], &[]);
    assert_success(&headless, "headless");
    let run_lines = env.run_lines();
    assert!(
        run_lines.last().unwrap().contains("--no-graphics"),
        "{run_lines:?}"
    );

    // headless, когда уже headless — no-op
    let n_runs = env.run_lines().len();
    let headless2 = env.run(&["headless", env.vm.as_str()], &[]);
    assert_success(&headless2, "headless когда уже headless");
    assert!(String::from_utf8_lossy(&headless2.stdout).contains("уже запущена headless"));
    assert_eq!(env.run_lines().len(), n_runs, "рестартов быть не должно");

    // вернуться в gui, затем gui, когда уже gui — no-op
    let gui_again = env.run(&["gui", env.vm.as_str()], &[]);
    assert_success(&gui_again, "gui после headless");
    let n_runs = env.run_lines().len();
    let gui2 = env.run(&["gui", env.vm.as_str()], &[]);
    assert_success(&gui2, "gui когда уже gui");
    assert!(String::from_utf8_lossy(&gui2.stdout).contains("уже запущена с графикой"));
    assert_eq!(env.run_lines().len(), n_runs, "рестартов быть не должно");
    env.kill_runners();
}

#[test]
fn destroy_asks_confirmation() {
    let env = setup("confirm");
    env.run(&["create", env.vm.as_str()], &[]);
    // пустой stdin → отмена
    let deny = env.run(&["destroy", env.vm.as_str()], &[]);
    assert_success(&deny, "destroy без подтверждения");
    assert!(String::from_utf8_lossy(&deny.stdout).contains("отменено"));
    assert!(
        env.state_dir().join(format!("{}.conf", env.vm)).exists(),
        "VM должна остаться"
    );
    // stdin "y" → удаляет
    let yes = env.run_stdin_text(&["destroy", env.vm.as_str()], "y\n");
    assert_success(&yes, "destroy с подтверждением");
    assert!(!env.state_dir().join(format!("{}.conf", env.vm)).exists());
    env.kill_runners();
}

#[test]
fn missing_vm_errors() {
    let env = setup("missing");
    let up = env.run(&["up", env.vm.as_str()], &[]);
    assert_fail(&up, "up несуществующей");
    assert!(
        String::from_utf8_lossy(&up.stderr)
            .contains(&format!("не найдена. Сначала: tartctl create {}", env.vm)),
        "{}",
        out_str(&up)
    );
    let ssh = env.run(&["ssh", env.vm.as_str()], &[]);
    assert_fail(&ssh, "ssh несуществующей");
    let mount = env.run(&["mount", env.vm.as_str(), "list"], &[]);
    assert_fail(&mount, "mount несуществующей");
    assert!(String::from_utf8_lossy(&mount.stderr).contains("не найдена"));
    env.kill_runners();
}

#[test]
fn pull_requires_argument() {
    let env = setup("pull");
    let pull = env.run(&["pull"], &[]);
    assert_fail(&pull, "pull без аргумента");
    assert!(String::from_utf8_lossy(&pull.stderr).contains("usage: tartctl pull"));
    let pull_ok = env.run(&["pull", "ghcr.io/x/y:tag"], &[]);
    assert_success(&pull_ok, "pull с образом");
    assert!(env.calls_log().contains("pull ghcr.io/x/y:tag"));
    env.kill_runners();
}

#[test]
fn mount_add_remove_list_flow() {
    let env = setup("mountflow");
    let proj = env.project("proj", &[("f.txt", "x")]);
    let docs = env.project("docs", &[("d.txt", "y")]);
    env.run(&["create", env.vm.as_str()], &[]);

    let add = env.run(
        &[
            "mount",
            env.vm.as_str(),
            "add",
            proj.to_str().unwrap(),
            "work",
            "--ro",
        ],
        &[],
    );
    assert_success(&add, "mount add --ro");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert_eq!(
        mounts,
        format!("{}\twork\tro\n", proj.display()),
        "{mounts}"
    );

    let add2 = env.run(
        &["mount", env.vm.as_str(), "add", docs.to_str().unwrap()],
        &[],
    );
    assert_success(&add2, "mount add без алиаса");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    // алиас по умолчанию = имя каталога, без флагов
    assert!(
        mounts.contains(&format!("{}\tdocs\n", docs.display())),
        "{mounts}"
    );

    let list = env.run(&["mount", env.vm.as_str(), "list"], &[]);
    assert_success(&list, "mount list");
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(
        list_out.contains("HOST -> MOUNT NAME [FLAGS]"),
        "{list_out}"
    );
    assert!(list_out.contains(" [ro]"), "{list_out}");

    let remove = env.run(
        &["mount", env.vm.as_str(), "remove", proj.to_str().unwrap()],
        &[],
    );
    assert_success(&remove, "mount remove");
    let mounts = fs::read_to_string(env.mounts_file(&env.vm)).unwrap();
    assert!(!mounts.contains("work"), "{mounts}");
    let remove_again = env.run(
        &["mount", env.vm.as_str(), "remove", proj.to_str().unwrap()],
        &[],
    );
    assert_success(&remove_again, "повторный remove");
    assert!(String::from_utf8_lossy(&remove_again.stdout).contains("не найден"));
    env.kill_runners();
}
