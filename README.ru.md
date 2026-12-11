# vmcrate

<p align="center"><img src="docs/assets/vmcrate-mascot.png" alt="Маскот vmcrate — бобтейл-кальмар" width="160"></p>

**VM-песочницы для разработки и работы ИИ-агентов.** Запускайте macOS- и Linux-гостей на macOS-хосте через Tart или Linux-гостей на Linux-хосте через vetu. Явно выбирайте каталоги для общего доступа, передавайте секреты отдельно и управляйте проектом из нескольких VM через CLI.

> [English](README.md) · [Вики для пользователей и операторов](wiki/README.md) · [Пользовательские сценарии и реальные проверки](USER_CASES.md)

[![Rust](https://img.shields.io/badge/Rust-CLI-orange?logo=rust)](https://www.rust-lang.org/) [![Tart](https://img.shields.io/badge/Tart-macOS%20host-blue?logo=apple)](https://tart.run/) [![Гости Tart](https://img.shields.io/badge/Tart%20guests-macOS%20%2B%20Linux-blue)](https://tart.run/) [![vetu](https://img.shields.io/badge/vetu-Linux%20host-yellow?logo=linux)](https://github.com/openai/vetu) [![Гости vetu](https://img.shields.io/badge/vetu%20guests-Linux-yellow)](https://github.com/openai/vetu)

## Возможности

- Создание, запуск, просмотр состояния и удаление VM из терминала.
- Общий доступ только к разрешённым каталогам; `sanitize` передаёт гостю отфильтрованную read-only копию.
- Хранение секретов отдельно от аргументов команд и доставка в гостя через SSH/SCP.
- Идемпотентные provision-скрипты и сборка переиспользуемых образов из `Sandboxfile.yaml`.
- Управление проектами из нескольких VM через compose, зависимости, профили и сеть между гостями.
- Логи приложения и audit-журнал решений безопасности.

## Поддержка хостов и гостей

| Хост | Backend | Гости | Ограничения |
|---|---|---|---|
| macOS 13+ на Apple Silicon | [Tart](https://tart.run) 2.x | macOS, Linux | Гость Windows не поддерживается. |
| Linux | [vetu](https://github.com/openai/vetu) | Linux | Через vmcrate нет host-маунтов, GUI и Rosetta. |
| Linux с установленным Tart | [Tart](https://tart.run) 2.x | macOS, Linux | Адаптер разрешает выбор; live-запуск Linux/Tart здесь не проверялся. |
| Windows | — | — | Backend QEMU зарезервирован, но не реализован. |

Конфигурация задаёт backend по умолчанию; каждый сервис Compose может переопределить его через `backend: tart` или `backend: vetu`. План проверяет каждый сервис на совместимость с хостом до изменений. Linux разрешён проверками адаптеров Tart и Vetu, поэтому Compose может спланировать смешанные backend; этот путь покрыт shim-тестами в CI, но не запускался на реальных Linux VM. Управляемая сеть соседних VM (`links`, `compose net`, `net pair`) требует Tart для обоих связанных сервисов и общей NAT-сети; межbackend-связи отклоняются до создания VM. vmcrate не настраивает Linux bridge и маршрутизацию для vetu; его сеть по умолчанию локальна хосту. Вложенная виртуализация зависит от хоста и гипервизора.

Сервис Compose может выбрать backend, если adapter поддерживается этим хостом. Старые имена `microvm`, `micro-vm` и `microsandbox` по-прежнему обозначают Vetu; они не выбирают отдельный microVM-runtime. SDK отдельной microVM оценивался, но не интегрирован как поддерживаемый backend. `apple` — псевдоним зарезервированного `avf`; имя `qwen` не распознаётся.

OpenVMM зарезервирован для будущей интеграции. Имя распознаётся, но операции VM заблокированы до реализации и проверки контракта runtime и гостевого агента.

Заметки о релизе и ограничения проверок: [0.1.0](docs/releases/0.1.0.md). Публичное версионирование начинается с 0.1.0; прежние внутренние кандидаты заменены.

## Установка

На macOS установите Tart и системные SSH-утилиты, затем соберите vmcrate:

```bash
brew install openai/tools/tart
scripts/install.sh --user
hash -r
command -v vmcrate && vmcrate --version      # ожидается vmcrate 0.1.0
cmp -s target/release/vmcrate "$(command -v vmcrate)" && echo "byte-identical"
vmcrate init
```

На Linux установите vetu и настройте доступ к `/dev/kvm` и требуемые capabilities по его инструкции. Установите `ssh`, `scp` и `expect`; `rsync` нужен для sanitized-маунтов (сейчас они поддерживаются только Tart). На Linux встроенные значения по умолчанию — vetu и Linux-гости; явно задавайте `backend = "vetu"` только при переопределении default. См. [инструкцию vetu](https://github.com/openai/vetu/blob/main/INSTALL.md) и [настройку vmcrate](wiki/configuration-and-troubleshooting.md).

## Быстрый старт на macOS/Tart

```bash
vmcrate create dev --os macos --mount ~/Dev/myproject:work
vmcrate start dev
vmcrate keyinstall dev
vmcrate exec dev uname -m
vmcrate ssh dev
vmcrate stop dev
vmcrate rm dev -f
```

`exec` трактует каждый аргумент команды буквально и сохраняет его границу на POSIX-оболочках гостя. Чтобы намеренно использовать shell-операторы или подстановки, запустите `vmcrate exec dev sh -c 'команда с shell-синтаксисом'`. См. [контракт управляемого SSH-транспорта](docs/sandbox/ssh-transport.md).

Для Linux-гостя на Tart укажите `--os linux`. На Linux-хосте с vetu поддерживаются только Linux-гости. Первая загрузка образа может занимать несколько гигабайт.

На Linux создайте гостя Linux командой `vmcrate create dev`, затем используйте те же `start`, `keyinstall`, `exec`, `stop` и `rm`. Значения по умолчанию для Linux — vetu и Linux; host-маунты на этом backend недоступны.

## Ресурсы VM и значения по умолчанию

Задайте общие defaults в `~/.config/vmcrate/config.toml`. Флаги `vmcrate create` переопределяют их для конкретной VM:

```toml
default_os = "macos"
default_cpu = 4
default_memory_mb = 4096
default_disk_gb = 60

[image]
macos = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
linux = "ghcr.io/cirruslabs/ubuntu:latest"
```

Встроенные значения ресурсов: 4 vCPU, 4096 МиБ памяти и диск 60 ГБ. ОС гостя по умолчанию — macOS на Tart и Linux на vetu. Образ выбирается по ОС гостя. Сервисы Compose наследуют выбранный backend, если не задать свой `backend`. Ресурсы одной VM можно переопределить флагами `--cpu`, `--memory` (МиБ) и `--disk` (ГБ):

```bash
vmcrate create worker --os linux --cpu 8 --memory 8192 --disk 120
```

CPU и память применяются при каждом `start`, а размер диска задаётся сразу после клонирования. Оба поддерживаемых backend умеют увеличивать диск клона, но не уменьшать. Если запрошенный размер меньше диска базового образа, vmcrate покажет предупреждение, а гость сохранит исходный размер диска.

Переменные для глобальных значений: `VMCRATE_DEFAULT_CPU`, `VMCRATE_DEFAULT_MEMORY_MB`, `VMCRATE_DEFAULT_DISK_GB` и `VMCRATE_DEFAULT_OS`. В Compose можно задать `cpu`, `memory_mb` и `disk_gb` для каждой VM; если поле не задано, применяется глобальный default. Подробнее — в [руководстве по конфигурации](wiki/configuration-and-troubleshooting.md).

## Частые задачи

```bash
# Несколько маунтов
vmcrate mount dev add --path ~/Dev/app:work --path ~/Dev/spec:spec:ro

# Секрет читается из stdin
printf '%s' "$NPM_TOKEN" | vmcrate secret dev set NPM_TOKEN
vmcrate secret dev push --key NPM_TOKEN

# Ключи провайдера хранятся на хосте и не передаются через аргументы
printf '%s' "$OPENAI_API_KEY" | vmcrate provider set openai-dev --kind openai --model MODEL_ID
vmcrate provider set local-fixture --kind local --port 8765 --model MODEL_ID
vmcrate provider list
```

`provider set --kind openai` отклоняет ввод с терминала и читает ограниченный по размеру ключ из pipe или перенаправленного файла. Локальный Responses-вариант не хранит ключ и обращается только к указанному loopback-порту. `provider list` никогда не показывает значения ключей. Подробнее — в [контракте провайдера и запуска](docs/sandbox/run-contract.md).

```bash
# Повторяемая настройка гостя
vmcrate provision dev --script scripts/bootstrap.sh

# Проектные VM и собственный образ
vmcrate compose -f vmcrate-compose.yaml up
vmcrate build -f Sandboxfile.yaml
```

Полный список команд — в [справочнике CLI](wiki/cli.md), инструкции по задачам — в [вики](wiki/README.md).

### Мониторинг

`vmcrate events` ищет по структурированному JSONL-потоку (сейчас это решения `kind=egress`) с `--kind`, `--grep`, `--since 15m`, `--limit` и `--json`. `vmcrate tui` открывает живой дашборд: `q` — выход, `r` — обновление, `j`/`k` — навигация, `Enter` — лог выбранной VM, `a` — возврат к событиям. События привязаны к адресату, поэтому `--vm` фильтрует по тексту subject, а не по имени VM.

## Модель безопасности

Маунты добавляются явно и должны находиться в `allowed_mount_roots` (по умолчанию `~/Dev`). Системные пути и хранилище секретов vmcrate запрещены. Файлы, похожие на секреты, запрещаются или вызывают предупреждение согласно `secret_policy`; `sanitize` исключает заданные шаблоны и передаёт копию только для чтения. Значения секретов не передаются в argv и не попадают в audit-лог. Подробнее: [маунты и безопасность](wiki/mounts-and-security.md), [секреты](wiki/secrets-and-oauth.md).

SSH host keys закрепляются отдельно для каждой VM в `"${VMCRATE_STATE_DIR:-$HOME/.vmcrate}"/ssh_known_hosts`; изменившийся ключ отклоняется, а `vmcrate rm` удаляет закрепление. Первое подключение использует OpenSSH `accept-new` и доверяет впервые полученному ключу, поэтому запускайте VM в доверенной сети хоста.

### Доступ к Docker на хосте

Linux-VM может получить доступ к выбранному Docker context хоста после явного включения: `vmcrate docker enable NAME`. Доступ по умолчанию выключен; отзовите его командой `vmcrate docker disable NAME`. Context должен указывать на локальный Unix-сокет `docker.sock`; TCP endpoints и не-Linux гости отклоняются. vmcrate пересылает сокет через закреплённое SSH-соединение VM в `/tmp/vmcrate-docker.sock` внутри гостя. Чтобы использовать Docker, задайте в госте `DOCKER_HOST=unix:///tmp/vmcrate-docker.sock`; SSH-сервер гостя должен разрешать пересылку удалённых Unix-сокетов. Такой доступ передаёт процессам гостя полномочия Docker daemon хоста — часто эквивалентные root-доступу к хосту, включая потенциальное чтение файлов хоста. Включайте его только для доверенных VM и нагрузок. Команда `info` показывает состояние доступа. Пересылка запускается вместе с VM и останавливается при `stop` или `rm`.

## Состояние и диагностика

По умолчанию состояние хранится в `~/.vmcrate`; путь меняется через `VMCRATE_STATE_DIR`. `vmcrate doctor --name NAME` выполняет ограниченные по времени проверки backend-статуса и журнала операций одной VM только для чтения. Команда сообщает о незавершённом намерении, не определяя, выполняется ли операция сейчас или была прервана, и не исправляет состояние. Для диагностики также используйте `vmcrate info NAME`, `vmcrate logs NAME`, флаги `-v`/`-vv` и `RUST_LOG`. События безопасности находятся в `"${VMCRATE_STATE_DIR:-$HOME/.vmcrate}"/logs/audit.log`. Подробнее: [контракт doctor](docs/sandbox/recovery-contract.md).

## Разработка

```bash
cargo test
VMCRATE_E2E=1 cargo test --test e2e -- --nocapture
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Обычный набор тестов использует подмены гипервизора и SSH. Сквозной E2E-тест требует реальный Tart и заранее загруженный образ. См. [покрытие тестами](wiki/testing.md) и [пользовательские сценарии](USER_CASES.md).

## Лицензия

См. [LICENSE](LICENSE), если этот файл присутствует в checkout.
