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
[--mount ПУТЬ[:АЛИЯС][:ro]]`, `up <имя> [--gui]`, `gui`, `headless`, `ssh`,
`exec`, `keyinstall`, `mount <имя> add|list|remove`, `ip`, `stop`,
`destroy [-f]`, `list` (`ls`), `pull`.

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
allowed_mount_roots = ["/Users/you/Dev"]   # или строка "~/Dev:/work" через ':'
ip_wait_seconds = 180
secret_policy = "deny"         # deny | warn
secret_scan_depth = 4
state_dir = "/Users/you/.tart-sandbox"
```

`SANDBOX_CONFIG=/путь/config.sh` — явный путь к старому конфигу.

## Файлы состояния (форматы 1:1 с bash)

```text
~/.tart-sandbox/
├── <имя>.conf                  # KEY=value (BASE_IMAGE, OS, SSH_*, CPU, …)
├── <имя>.mounts                # host<TAB>алиас[<TAB>флаги]
├── <имя>.pid                   # pid процесса tart run
├── logs/<имя>.log              # вывод tart run
└── id_ed25519_sandbox(.pub)    # SSH-ключ всех песочниц
```

## Отличия от bash-версии

- префикс сообщений `[tartctl]` вместо `[sandbox]`;
- `tart run` запускается через собственную process group (аналог `nohup … &`),
  без зомби; режим gui/headless определяется по cmdline живого процесса — так же;
- конфиг опционально в TOML; `config.sh` полностью поддерживается;
- roadmap bash-версии (`--disk`, rosetta-флаг в `create`, sanitized mount,
  ssh-config sync) не реализован — сначала паритет (`ROSETTA` в `.conf`
  подхватывается при `up`, как и раньше).

## Разработка

```bash
cargo nextest run          # 15 unit + 11 интеграционных (подменный tart-шим)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Интеграционные тесты не требуют ни реального Tart, ни сети: подменный `tart`
(шим на bash) подставляется через `TART_BIN`, `ssh` — через PATH.
