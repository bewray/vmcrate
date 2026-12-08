# tartctl — менеджер Tart VM-песочниц для ИИ-агентов (Rust)

Полный порт `../tart-sandbox/sandbox.sh` (555 строк bash) на Rust.
Тот же CLI, те же сообщения, те же форматы файлов состояния — bash-версия
остаётся рядом как reference, существующие VM работают без миграции.

## Установка

```bash
cd Infra/tartctl
cargo build --release
# бинарник: target/release/tartctl (можно симлинкнуть в ~/.local/bin)
```

Требования: macOS 13+ на Apple Silicon, [Tart 2.x](https://tart.run)
(`brew install openai/tools/tart`), `expect`/`ssh` (есть в macOS).

## Быстрый старт

```bash
tartctl init                                   # проверка tart + SSH-ключ песочниц
tartctl create dev --mount ~/Dev/myproject    # клон базового образа + маунт
tartctl up dev                                 # запуск в фоне + ожидание IP
tartctl keyinstall dev                         # один раз залить ключ в гостя
tartctl ssh dev                                # интерактивный вход
tartctl exec dev 'uname -m'                    # команда без входа
tartctl stop dev && tartctl destroy dev -f    # уборка
```

## Команды (полный паритет с sandbox.sh)

`init`, `create <имя> [--image] [--os] [--user/--pass] [--cpu/--memory]
[--disk GB] [--rosetta] [--mount ПУТЬ[:АЛИЯС][:ro][:sanitize]]`, `up <имя>
[--gui]`, `gui`, `headless`, `ssh`, `exec`, `keyinstall`, `mount <имя>
add|list|remove` (`add` понимает `--ro`, `--force`, `--sanitize`), `sync`,
`ip`, `stop`, `destroy [-f]`, `list` (`ls`), `pull`.

## Безопасность (fail closed)

- монтируется только явно добавленное и только из белого списка
  `ALLOWED_MOUNT_ROOTS` (по умолчанию `~/Dev`);
- системные пути (`$HOME`, `/`, `/Users`, `/System`, `/Library`, `/private`,
  `/etc`, `/usr`, `/bin`, `/sbin`, `/var`, `/opt`) запрещены всегда — `--force`
  не помогает;
- секреты в маунтах (`.ssh`, `.env`, `*.pem`, `id_rsa*`, …) — политика
  `SECRET_POLICY=deny` (запрет) / `warn` (предупреждение); осознанный обход —
  `mount add --force`; `.env.example` секретом не считается, служебные
  каталоги (`.git`, `node_modules`, …) не сканируются, глубина —
  `SECRET_SCAN_DEPTH`;
- **sanitized-маунты**: `mount add <путь> [имя] --sanitize` (или
  `create --mount ПУТЬ:АЛИЯС:sanitize`) не отдаёт гостю оригинал, а строит
  rsync-копию в `~/.tart-sandbox/sync/<имя>/<алиас>/` **без секретов** —
  секреты не запрещают маунт, а исключаются из копии (полный обход, без лимита
  глубины и без пропуска служебных каталогов). В госте копия всегда read-only,
  изменения в оригинал не переносятся; освежить — `tartctl sync <имя>`
  (копия также перестраивается при каждом `up`; rsync упал — запуск отменяется);
- **повторная проверка всех маунтов при каждом `up`.**

## Конфигурация

Приоритет: env (`SANDBOX_*`, `TART_BIN`) → `~/.config/tartctl/config.toml` →
`./config.sh` (старый формат, ключи 1:1 с bash-версией) → дефолты.

Новый формат (пример):

```toml
tart_bin = "tart"
vm_name_prefix = "sandbox-"
default_image = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
default_os = "macos"          # macos | linux
default_ssh_user = "admin"
default_ssh_password = "admin"
default_cpu = 4
default_memory_mb = 4096
default_disk_gb = 60           # размер диска новой VM (только увеличение)
allowed_mount_roots = ["/Users/you/Dev"]   # или строка "~/Dev:/work" через ':'
ip_wait_seconds = 180
secret_policy = "deny"         # deny | warn
secret_scan_depth = 4
ssh_config_sync = true         # обновлять ~/.ssh/config при up/destroy
state_dir = "/Users/you/.tart-sandbox"
```

`SANDBOX_CONFIG=/путь/config.sh` — явный путь к старому конфигу.

## Файлы состояния (форматы 1:1 с bash)

```text
~/.tart-sandbox/
├── <имя>.conf                  # KEY=value (BASE_IMAGE, OS, SSH_*, CPU, DISK_GB, ROSETTA, IP, …)
├── <имя>.mounts                # host<TAB>алиас[<TAB>флаги] (ro, force, sanitize)
├── <имя>.pid                   # pid процесса tart run
├── logs/<имя>.log              # вывод tart run
├── sync/<имя>/<алиас>/         # sanitized-копии маунтов (без секретов)
└── id_ed25519_sandbox(.pub)    # SSH-ключ всех песочниц
```

Плюс управляемый блок `# BEGIN/END tartctl-managed` в `~/.ssh/config`:
`Host <имя>` → IP, User, IdentityFile песочниц. Обновляется при каждом
успешном `up` (запись `ssh sandbox-dev` работает из любого терминала),
убирается при `destroy`; всё вне блока не трогается. Отключается
`SSH_CONFIG_SYNC=no` / `ssh_config_sync = false`.

## Отличия от bash-версии

- префикс сообщений `[tartctl]` вместо `[sandbox]`; весь вывод CLI — на
  английском (bash-версия выводит по-русски);
- `tart run` запускается через собственную process group (аналог `nohup … &`),
  без зомби; режим gui/headless определяется по cmdline живого процесса — так же;
- конфиг опционально в TOML; `config.sh` полностью поддерживается;
- roadmap bash-версии реализован: `--disk` при `create` (через
  `tart set --disk-size`; tart умеет только увеличивать диск), `--rosetta`
  при `create` (для `--os linux`; в `.conf` пишется `ROSETTA=yes`),
  sanitized-маунты с командой `sync`, автообновление `~/.ssh/config`.
  В `.conf` добавляются ключи `DISK_GB` и `IP` — bash-версия их молча
  игнорирует, VM остаются взаимозаменяемыми;
- bash-референс заморожен (снапшот без изменений: `/tmp/tart-sandbox`).

## Платформенный слой

Весь OS-специфичный код собран в `src/platform.rs` — единственный шов для
будущих бэкендов и гостей:

- `GuestOs` — macos | linux; **windows** зарезервирован: тип и валидация есть,
  но `tartctl create --os windows` падает с понятной ошибкой «not supported
  yet», пока не появится бэкенд;
- `HostOs` + `system_zones(host)` — системные зоны запрета маунтов по хосту
  (`/System`, `/Library`, … для macOS; `C:\Windows`, `C:\Program Files`, …
  для Windows; `/etc`, `/boot`, … для Linux);
- `home_dir()` — `$HOME` или `%USERPROFILE%` (конфиг, ssh-config, state dir);
- гостевые пути маунтов по типу гостя: `/Volumes/My Shared Files/<имя>` для
  macOS-гостей, `/mnt/shared/<имя>` для Linux (раньше сообщение всегда
  показывало macOS-путь), `Z:\` — provisional для Windows.

Ничего OS-специфичного вне этого модуля — команды и домен не хардкодят пути.

## Инфраструктура тестов

- Тесты полностью чистят за собой: unit-тесты используют `crate::testutil::TempDir`
  (удаление в `Drop` — срабатывает даже при панике), интеграционные — `Env::drop`.
  После прогона не остаётся ни файлов, ни процессов.
- Интеграционные тесты шлют вызовы в шимы по `TART_BIN`; `ssh`/`expect` подменяются
  через `fakebin` в `PATH`.

## Разработка

```bash
cargo nextest run          # 34 unit + 27 интеграционных (шимы tart/rsync/ssh/expect)
cargo llvm-cov --summary-only   # покрытие строк ≥85% (сейчас ~93%)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Приходящим из Go: разбор архитектуры и кода с параллелями к Go —
[ARCHITECTURE.md](ARCHITECTURE.md).

Интеграционные тесты не требуют ни реального Tart, ни сети: подменный `tart`
(шим на bash) подставляется через `TART_BIN`, `ssh` — через PATH.
