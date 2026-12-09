# vmcrate

**vmcrate** — менеджер VM-песочниц на [Tart](https://tart.run) для безопасной
работы ИИ-агентов с вашим кодом. Плоские файлы состояния в `~/.vmcrate`,
предсказуемый CLI и fail-closed безопасность по умолчанию.

> English version: [README.md](README.md)

Возможности:

* Песочницы на Virtualization.framework (macOS) и — через vetu-бекенд — на
  Cloud Hypervisor (Linux): гость изолирован от хоста, агент видит только
  то, что явно примонтировано.
* Fail-closed безопасность: белый список корней, запрет системных зон,
  скан секретов, sanitized-копии; каждое решение попадает в audit-лог.
* Секреты без утечек: хранение `0600` на хосте, доставка по scp, значения
  только через stdin — никогда в argv и логах.
* Проекты из нескольких VM: `vmcrate-compose.yaml` с `depends_on`, профилями
  и per-OS образами; значения из `.env` подставляются как `${VAR}`.
* Свои образы VM: `Sandboxfile.yaml` — рецепт в духе Dockerfile, результат
  — переиспользуемый локальный образ.
* Связь гостей между собой: managed-блоки `/etc/hosts` и `net pair` для
  ssh-доверия mac↔linux без nested-виртуализации.
* Мультиязычный вывод: `locale = "en" | "ru"` (Symfony-стиль каталогов,
  `%плейсхолдеры%`); по умолчанию берётся из `LANG`.

## Быстрый старт

macOS 13+ на Apple Silicon, [Tart 2.x](https://tart.run)
(`brew install openai/tools/tart`), `expect`/`ssh` (есть в macOS).

Платформы:

| Хост | Статус |
|---|---|
| macOS 13+ (Apple Silicon) | поддерживается сегодня |
| Linux | поддерживается — `BACKEND=vetu` ([openai/vetu](https://github.com/openai/vetu); только Linux-гости, маунтов пока нет) |
| Windows | todo — зарезервирован бекенд `qemu` (ROADMAP §8) |

Гости: macOS и Linux сегодня, Windows-гость зарезервирован (`os list`).

```bash
cd Infra/vmcrate
scripts/install.sh --user    # сборка + установка в ~/.local/bin — вызов из
                             # любого места; повторный запуск подхватит новую
                             # версию (системно: sudo scripts/install.sh)
vmcrate init                                 # проверка tart + SSH-ключ песочниц
vmcrate create dev --mount ~/Dev/myproject   # клон базового образа + маунт
vmcrate start dev                               # запуск в фоне + ожидание IP
vmcrate keyinstall dev                       # один раз залить ключ в гостя
vmcrate exec dev 'uname -m'                  # команда в госте без входа
vmcrate stop dev && vmcrate rm dev -f   # уборка
```

Мульти-VM проект — две compose-команды плюс глобальный `ps`:

```bash
vmcrate compose up      # порядок по depends_on, ожидание IP — параллельно
vmcrate compose down    # остановить и удалить всё, почистить ssh-config
```

`vmcrate ps` показывает все песочницы (docker ps) — проектные VM тоже здесь.

## Использование

| Команда | Что делает |
|---|---|
| `create <имя> [--os macos\|linux] [--image] [--cpu/--memory/--disk] [--rosetta] [--mount ПУТЬ[:АЛИЯС][:ro][:sanitize]]` | клон базового образа в новую VM |
| `start <имя> [--gui]` · `restart [--gui/--headless]` | запуск · перезапуск (docker restart; флаги переключают режим экрана) |
| `ssh <имя>` · `exec <имя> <cmd…>` | интерактивный вход · команда без входа |
| `keyinstall <имя>` | залить SSH-ключ в гостя (один раз после create+start) |
| `ip <имя>` · `ps` · `logs <имя>` · `info <имя>` | IP гостя · все песочницы · хвост лога · факты одной VM · пре-пул образа |
| `cp <vm>:<путь> <путь>` · `cp <путь> <vm>:<путь>` | копирование хост↔гость (синтаксис docker cp) |
| `stop <имя>` · `restart <имя>` · `rm <имя> [-f]` | остановка · перезапуск (docker restart) · удаление VM с метаданными |
| `mount <имя> add\|list\|remove` | маунты: несколько путей через повторяемый `--path`, `remove --alias` |
| `sync <имя>` | перестроить sanitized-копии маунтов |
| `secret <имя> set\|setf\|list\|rm\|push\|wipe` | секреты: хост-хранилище + доставка в гостя |
| `provision <имя> --script … [--force] [--only]` | идемпотентная доустановка (маркеры с sha256) |
| `os list` | каталог гостевых ОС и per-OS дефолтные образы |
| `init` | проверка бекенда и генерация SSH-ключа песочниц |
| `compose [-f файл] config\|pull\|up\|stop\|restart\|down\|exec\|logs\|net` | оркестрация проекта |
| `build [-f Sandboxfile.yaml] [--tag] [--env-file]` | собрать переиспользуемый образ VM |
| `net pair\|unpair <a> <b>` | ssh-доверие guest→guest |
| `-v/-q`, `RUST_LOG` | уровни логов; файлы журналов — в `$STATE_DIR/logs/` |

## Безопасность (fail closed)

* Монтируется только явно добавленное и только из белого списка
  `allowed_mount_roots` (по умолчанию `~/Dev`); все маунты перепроверяются
  при каждом `up`.
* Системные зоны (`$HOME`, `/`, `/Users`, `/System`, `/Library`, `/private`,
  `/etc`, `/usr`, `/bin`, `/sbin`, `/var`, `/opt`) запрещены всегда —
  `--force` не помогает. Путь канонизируется: `..`-traversal и symlink-эскейпы
  не проходят.
* Имена VM, алиасы маунтов и SSH_USER проходят белый список символов на
  границе — path traversal в state-каталоге и shell-инъекции в госте
  невозможны; SSH_PASSWORD уходит в expect через окружение, а не в скрипт.
* Секреты в маунтах (`.ssh`, `.env`, `*.pem`, `id_rsa*`, …): политика
  `secret_policy = "deny"|"warn"`; осознанный обход — `mount add --force`
  (громкое предупреждение + запись в audit). `.env.example` секретом не
  считается, `.git`/`node_modules` не сканируются, глубина — `secret_scan_depth`.
* **Sanitized-маунты** (`--sanitize`) не отдают гостю оригинал: строится
  rsync-копия без секретов (полный обход дерева, без лимита глубины) в
  `~/.vmcrate/sync/<имя>/<алиас>/`; в госте она read-only.
* Хранилище секретов (`$STATE_DIR/secrets/`) не монтируется никогда — даже
  подкаталогом и даже с `--force`.
* Каждое security-решение — плоская строка в `$STATE_DIR/logs/audit.log`:
  `mount_allowed`, `mount_denied`, `secret_pushed`, `provision_step_done`, …

Отдельная regression-сьют на побеги из песочницы — `cargo test --test security`.

## Проекты

### compose — мульти-VM из одного файла (`vmcrate-compose.yaml`)

```yaml
settings:
  prefix: myproj-             # имена VM: myproj-<name>

vm:
  - name: mac-builder
    os: macos                 # macos | linux | windows (reserved)
    cpu: 8
    mounts: ["../project:work:sanitize", "../docs:docs:ro"]
    secrets: [NPM_TOKEN]      # доставляются в гостя после up
    provision: [bootstrap/01-tools.sh]
    links: [linux-runner]     # /etc/hosts peer-записи в обоих гостях
    auto_provision: true
  - name: linux-runner
    os: linux
    depends_on: [mac-builder]
    profiles: [full]
```

`depends_on` задаёт порядок запуска (топологические уровни), ожидание IP
внутри уровня идёт параллельно; `profiles` включаются флагом `--profile`;
`links` после `up` синхронизирует managed-блок `/etc/hosts` внутри каждого
связанного гостя (`<имя>.vmcrate.local` → IP) — рабочая схема mac↔linux без
nested-виртуализации; `compose net status|sync` — состояние и ре-синк после
смены DHCP. `vmcrate net pair a b` выдаёт гостю `a` ssh-доступ к `b`
(keypair живёт на хосте; `--push-key` кладёт приватную половину в гостя —
осознанный риск с предупреждением).

### Sandboxfile — свой образ VM (в духе Dockerfile)

```yaml
from: ghcr.io/cirruslabs/ubuntu:latest   # базовый образ
tag: myproj-base                         # имя собранного образа
os: linux                                # опционально
run:                                     # шаги по порядку, как RUN
  - scripts/01-apt.sh                    # файл-скрипт (относительно рецепта)
  - apt-get install -y curl              # инлайн-команда
```

`vmcrate build` клонирует базу, применяет шаги по ssh и останавливает VM —
остановленная VM и есть образ (`tart list` её видит). В compose-проекте он
подключается строкой `build: Sandboxfile.yaml` и строится лениво при первом
`up`; `image` и `build` одновременно — ошибка. Пересборка поверх
существующего тега запрещена (сначала `rm`).

### .env — значения для `${VAR}` в YAML

Рядом с compose-файлом или рецептом кладётся `.env` (формат docker-compose:
`KEY=value`, `#`-комментарии, `export`, кавычки):

```yaml
settings:
  prefix: ${PREFIX:-sandbox-}
vm:
  - name: ${SVC}
    image: ${IMAGE:?задайте IMAGE в .env}
    mounts: ["${DIR}/src:work"]
```

* Операторы: `${VAR}`, `${VAR:-default}` (unset и пустое), `${VAR-default}`
  (только unset), `${VAR:?текст}` — ошибка, если переменной нет; `$$` —
  литеральный `$`.
* Приоритет: переменная оболочки > `.env` > дефолт; `--env-file ПУТЬ`
  задаёт файл явно (должен существовать).
* Область — host-side поля; `$` внутри гостевых `run:`-шагов разворачивает
  shell гостя.
* `.env` — не для секретов: подставленное значение видно в `compose config`;
  токены — через `vmcrate secret`, а `.env` в монтируемых каталогах и так
  под запретом SecretScanner.

## Конфигурация

Приоритет: env (`VMCRATE_*`) → `~/.config/vmcrate/config.toml` → дефолты.
Каждый ключ адресуется как `VMCRATE_<КЛЮЧ>` (например, `VMCRATE_TART_BIN`,
`VMCRATE_STATE_DIR`, `VMCRATE_LOCALE`).

```toml
locale = "ru"                   # язык интерфейса: en | ru (по умолчанию — из $LANG)
backend = "tart"                # гипервизор: "tart" (macOS) или "vetu" (Linux);
                                # avf/qemu остаются зарезервированными (fail-closed)
vetu_bin = "vetu"               # значим только с BACKEND=vetu
tart_bin = "tart"
vm_name_prefix = "sandbox-"
default_os = "macos"           # macos | linux
default_cpu = 4
default_memory_mb = 4096
default_disk_gb = 60            # только увеличение (ограничение tart)
allowed_mount_roots = ["/Users/you/Dev"]
ip_wait_seconds = 180
secret_policy = "deny"          # deny | warn
secret_scan_depth = 4
ssh_config_sync = true          # managed-блок в ~/.ssh/config
state_dir = "/Users/you/.vmcrate"

[image]                         # per-OS дефолтные образы (create/compose)
macos = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
linux = "ghcr.io/cirruslabs/ubuntu:latest"
```

Язык интерфейса: `locale = "en" | "ru"` (или переменная `VMCRATE_LOCALE`);
если не задан — берётся из `LANG` (`ru*` → русский). Неизвестная локаль —
ошибка конфигурации (fail closed). Сообщения — Symfony-стиль: каталоги с
точечными ключами и `%плейсхолдерами%` (`src/i18n.rs`).

## Наблюдаемость

User-plane: префикс `[vmcrate] …` на языке локали. Operator-plane: `tracing`
на stderr (по умолчанию WARN; `-v` → DEBUG, `-vv` → TRACE, `-q` → только
ошибки, `RUST_LOG` сильнее флагов) и полный DEBUG-поток в
`$STATE_DIR/logs/vmcrate.YYYY-MM-DD.log` (ротация по дням, хранение 14 дней).
Security-решения дублируются в `$STATE_DIR/logs/audit.log`.

## Файлы состояния

```text
~/.vmcrate/
├── <имя>.conf                  # KEY=value (BASE_IMAGE, OS, SSH_*, CPU, DISK_GB, ROSETTA, IP, …)
├── <имя>.mounts                # host<TAB>алиас[<TAB>флаги] (ro, force, sanitize)
├── <имя>.pid                   # pid процесса tart run
├── secrets/<имя>/<KEY>         # значения секретов (0o600)
├── provisioned/<имя>/          # маркеры шагов provision (sha256)
├── logs/                       # tart run, vmcrate.YYYY-MM-DD.log, audit.log
├── sync/<имя>/<алиас>/         # sanitized-копии маунтов (без секретов)
└── id_ed25519_sandbox(.pub)    # SSH-ключ всех песочниц
```

Управляемый блок `# BEGIN/END vmcrate-managed` в `~/.ssh/config` даёт запись
`Host <имя>` (IP, User, IdentityFile) после каждого успешного `up` и убирается
при `rm`; всё вне блока не трогается. Отключается `ssh_config_sync = false`.

## Документация

* [**ARCHITECTURE.md**](ARCHITECTURE.md) — слои, карта модулей, платформенный шов
* [**ROADMAP.md**](ROADMAP.md) — план, решения и статусы
* [**USER_CASES.md**](USER_CASES.md) — сценарии UC-01…UC-10

## Разработка

```bash
cargo test                       # 117 unit + 70 cli + 16 security (шимы tart/vetu/rsync/ssh/expect/scp)
cargo test --test security       # только security-сьют: побеги из песочницы и инъекции
VMCRATE_E2E=1 cargo test --test e2e   # полный цикл на реальном Tart (вне CI)
cargo llvm-cov --summary-only    # покрытие строк ≥85%
cargo clippy --all-targets -- -D warnings && cargo fmt --check
cargo mutants -f 'src/security.rs' -f 'src/ssh.rs'   # мутационная проверка защитного кода
scripts/install.sh --user         # переустановка бинаря после изменений кода
```

Харнес общий (`tests/common`): шимы `tart`/`rsync`/`ssh`/`expect`/`scp` и
изолированный `HOME` на каждый тест; тесты чистят за собой даже при панике.
Весь OS-специфичный код — в `src/platform.rs`, единственном шове для будущих
бэкендов (windows-гость зарезервирован и отклоняется с понятной ошибкой).
