# USER CASES — vmcrate

Практические сценарии использования: роль → шаги → ожидаемый результат.
Команды даны как в терминале; «Результат» — что вы должны увидеть. Детали
флагов — `vmcrate <команда> --help`, архитектура — ARCHITECTURE.md.

## UC-01 — Песочница для ИИ-агента с нуля

**Роль:** разработчик отдаёт задачу ИИ-агенту в изолированной VM.
**Предусловия:** macOS 13+ Apple Silicon, установлен Tart (`brew install openai/tools/tart`).

```bash
vmcrate init                                   # проверка tart + SSH-ключ песочниц
vmcrate create agent --mount ~/Dev/myproj     # клон базового образа + маунт
vmcrate start agent                              # фоновый запуск + ожидание IP
vmcrate keyinstall agent                      # разово залить ключ в гостя
vmcrate exec agent 'uname -m'                 # команда без входа (BatchMode)
vmcrate ssh agent                             # интерактивная сессия
vmcrate stop agent && vmcrate rm agent -f
```

**Результат:** агент работает внутри VM; наружу виден только явно
смонтированный каталог из белого списка; секреты внутри маунта блокируются
политикой; `~/.ssh/config` содержит managed-блок `Host sandbox-agent` —
`ssh sandbox-agent` работает из любого терминала, при `rm` запись уходит.

## UC-02 — Несколько каталогов проекта (multi-mount)

**Роль:** разработчик даёт агенту исходники (rw), справочник (ro) и копию
зависимости без секретов (sanitize).

```bash
vmcrate mount agent add \
  --path ~/Dev/myproj \
  --path ~/Docs/spec:docs:ro \
  --path ~/Dev/client-lib:lib:sanitize
vmcrate mount agent list
vmcrate mount agent remove --alias lib      # хост-каталог переехал — алиаса достаточно
```

**Результат:** одним вызовом добавлены три маунта; в госте:
`/Volumes/My Shared Files/myproj` (rw), `…/docs` (ro), `…/lib` — read-only
rsync-копия **без секретов** (`.env`, `id_rsa*` и т.п. исключены полностью).
Коллизия алиасов (`--path A:work --path B:work`) отклоняется до записи
`.mounts`; `--ro/--force/--sanitize` применяются ко всем путям вызова.
Маунты применяются при следующем `up` (vmcrate напомнит).

## UC-03 — Доверить гостю токен, не утратив его (secrets)

**Роль:** агенту нужен рабочий токен (npm/GH), но монтировать `.env`
запрещено политикой.

```bash
vmcrate secret set agent NPM_TOKEN      # значение читается из stdin (не argv!)
npm_token_value_123^D
vmcrate secret setf agent ID_RSA ~/.ssh/id_rsa_client   # файл целиком (0600)
vmcrate secret list agent               # имена и размеры — значений нет
vmcrate secret push agent               # scp в гостя: ~/vmcrate-secrets/<KEY>, chmod 600
```

**Результат:** в госте `~/vmcrate-secrets/NPM_TOKEN` (0600); значение не
появляется в `ps`, в логах (заменяется на `***`), в audit-логе — только имя
и размер. Хранилище на хосте `$STATE_DIR/secrets/…` (0600) нельзя
смонтировать — политика отвергает явно. `secret rm agent NPM_TOKEN` удаляет
копию с хоста и из гостя; `secret wipe agent` чистит весь гостевой каталог.

## UC-04 — Доустановка инструментов в гостя (provision)

**Роль:** после `create`+`up` нужно поставить brew/apt-пакеты и инструменты
проекта — воспроизводимо и без повторов.

```bash
vmcrate provision agent --script bootstrap/01-tools.sh --script bootstrap/02-env.sh
vmcrate provision agent                                  # повтор: выполненное пропускается
vmcrate provision agent --force --only 2                 # перезапустить только шаг 2
tail -50 ~/.vmcrate/logs/sandbox-agent.provision.log
```

**Результат:** шаги исполняются через `ssh … /bin/sh -s` (ключ обязателен;
без него — подсказка `vmcrate keyinstall`). Идемпотентность по маркерам
`$STATE_DIR/provisioned/<имя>/<NN>-<slug>.done` с sha256 скрипта: тот же
контент — skip, изменённый — перезапуск, `--force` — всегда. Внутри шага
доступны `VMCRATE_VM_NAME`, `VMCRATE_VM_IP`, `VMCRATE_SECRETS_DIR`
(секреты читайте файлами из `~/vmcrate-secrets/`, не из env). Упавший шаг
останавливает цепочку, маркера не пишет, ошибка указывает на лог.

## UC-05 — Мульти-VM проект (compose)

**Роль:** команда собирает проект из mac-гостя (Xcode-сборка) и linux-гостя
(сервис/контейнеры), описывая всё одним файлом в репозитории.

`vmcrate-compose.yaml` рядом с проектом:

```yaml
settings:
  prefix: myproj-

vm:
  - name: mac-builder
    os: macos
    cpu: 8
    memory_mb: 8192
    mounts: ["../app:work:sanitize"]
    secrets: [NPM_TOKEN]
    provision: [bootstrap/01-tools.sh]
    links: [linux-runner]
    auto_provision: true
  - name: linux-runner
    os: linux
    provision: [bootstrap/02-apt.sh]
```

```bash
cd ~/Dev/myproj
vmcrate compose config            # валидация + эффективный план (покажет per-OS образы)
vmcrate compose pull              # пре-загрузка образов
vmcrate compose up                # create по depends_on, параллельный ожид IP
vmcrate ps                        # все песочницы (docker ps), включая проектные
vmcrate compose exec mac-builder 'swift --version'
vmcrate compose logs mac-builder  # хвост logs/myproj-mac-builder.log
vmcrate compose down              # stop + rm + метаданные + ssh-config
```

**Результат:** VM называются `myproj-mac-builder`/`myproj-linux-runner`
(проектный префикс не смешивается с глобальным); linux-гость получает
linux-образ автоматически; ключ ставится при необходимости, объявленные
секреты пушатся, provision-шаги выполняются при `auto_provision: true`
(иначе vmcrate подскажет команду). Отказ одной VM прерывает запуск;
`--keep-going` продолжает и печатает сводку; `--vm имя` запускает подмножество
с зависимостями; `--profile full` включает VM с профилями.

## UC-06 — mac-гость ↔ linux-гость: общение без nested-virt

**Роль:** сборка под Apple SDK должна ходить в linux-сервис по имени;
поднять Linux *внутри* macOS-гостя нельзя (nested-виртуализация недоступна),
поэтому VM — братские на одном хосте.

```bash
# в vmcrate-compose.yaml у mac-builder: links: [linux-runner]
vmcrate compose up
vmcrate compose net status        # VM / IP / пиры / состояние hosts
# внутри myproj-mac-builder:
ping linux-runner.vmcrate.local      # или короче: linux-runner.vmcrate.local
# гостю A нужен ssh-доступ к B (осознанно):
vmcrate net pair myproj-mac-builder myproj-linux-runner [--push-key]
vmcrate compose net sync          # после смены DHCP-lease
```

**Результат:** в `/etc/hosts` **каждого** связанного гостя появляется
managed-блок `# BEGIN/END vmcrate-managed` с IP пиров; блок обновляется при
`up` и `net sync`, не дублируется и не трогает чужие строки. `net pair`
генерит keypair на хосте, публичная половина авторизуется на второй VM;
приватная остаётся на хосте — в гостя только с `--push-key` (с предупреждением
о риске). `net unpair` чистит authorized_keys, ключи и запушенную копию.

## UC-07 — Выбор ОС гостя

```bash
vmcrate os list                   # каталог: macos/linux → дефолтные образы, rosetta, windows: reserved
vmcrate create builder --os linux # без --image → linux-образ (ubuntu), не macOS!
vmcrate info builder           # os: linux, image: ghcr.io/cirruslabs/ubuntu:latest, state, mounts
```

**Результат:** ОС и образ больше не расходятся (старый баг: `--os linux`
клонировал macOS-образ). Явный `--image` из чужого семейства даёт warning.
Сменить ОС существующей VM нельзя по определению — `info` это показывает;
нужна другая ОС — новая VM. `--os windows` зарезервирован: валиден в схеме
compose, но `create/up` на macOS-хосте дают «not supported yet».

## UC-08 — Разбор инцидента (логирование и аудит)

**Роль:** «агент не видит маунт / секрет не доставился / VM не стартовала».

```bash
vmcrate -v up agent               # DEBUG на stderr (-vv — trace, -q — только ошибки)
RUST_LOG=vmcrate=trace vmcrate compose up
ls ~/.vmcrate/logs/
tail ~/.vmcrate/logs/audit.log
```

**Результат:** `logs/vmcrate.YYYY-MM-DD.log` — полный DEBUG-поток (ротация
день, хранение 14 дней); `logs/audit.log` — плоские greppable-строки
`timestamp event subject detail`: `mount_allowed/denied` (+ причина:
system zone / whitelist / secret policy), `secret_set/pushed`,
`provision_step_done/failed`, `compose_up`, `net_paired/unpaired`.
Значения секретов везде заменены на `***`. `logs/<vm>.log` — stdout `tart run`,
`logs/<vm>.provision.log` — вывод шагов провижининга.

## UC-09 — Свой образ VM: Sandboxfile (аналог Dockerfile)

**Роль:** команде нужен не голый base-образ, а образ с уже установленным
окружением (apt/brew-пакеты, CLI), который переиспользуется несколькими VM
проекта — как Dockerfile + docker-compose `build:`.

`Sandboxfile.yaml` (рядом с проектом):

```yaml
from: ghcr.io/cirruslabs/ubuntu:latest
tag: myproj-base
os: linux
run:
  - scripts/01-apt.sh      # файл-скрипт (относительно рецепта)
  - apt-get install -y curl
```

```bash
vmcrate build                        # соберёт образ myproj-base (остановленная VM)
vmcrate build --tag myproj-base-v2   # тот же рецепт, другой тег
```

Или лениво из compose-файла (`build: Sandboxfile.yaml` у VM — образ строится
при первом `compose up`, если его ещё нет):

**Результат:** `tag` становится локальной остановленной VM-образом (видна в
`tart list`, клонируется другими VM); шаги выполняются по порядку внутри
гостя (Dockerfile-RUN семантика: файл-скрипт или инлайн-команда); build сам
поднимает VM, ставит ssh-ключ, прогоняет шаги и останавливает. Пересборка
поверх существующего тега запрещена — `vmcrate rm <tag> -f` сначала.
В compose: `image` и `build` одновременно — ошибка валидации.

## UC-10 — Персонализация проекта через .env (один compose на команду)

**Роль:** разработчик в команде; проект с VM описан один раз в git,
локальные различия (префикс имён, каталог с исходниками, образ) — в
незакоммиченном `.env`.

```bash
git clone … && cd myproj            # в репо: vmcrate-compose.yaml + .env.example
cp .env.example .env                # свои значения, .env не коммитится
```

`.env`:

```text
PREFIX=vlad-
SRC_DIR=/Users/vlad/Dev/myproj
WEB_IMAGE=ghcr.io/myteam/web:dev
```

`vmcrate-compose.yaml`:

```yaml
settings:
  prefix: ${PREFIX:?задайте PREFIX в .env}
vm:
  - name: web
    image: ${WEB_IMAGE}
    mounts: ["${SRC_DIR}:work"]
    links: [db]
  - name: db
    os: linux
```

```bash
vmcrate compose config                # план с подставленными значениями
vmcrate compose up                    # vlad-web, vlad-db; маунт из SRC_DIR
IMG=ghcr.io/myteam/web:pr-42 vmcrate compose up  # оболочка сильнее .env
```

**Результат:** один файл на команду, персональные значения вне git.
Приоритет как в docker-compose: shell > `.env` > дефолт; `${VAR:?}` роняет
запуск с понятным текстом, если teammate забыл скопировать `.env.example`.
Значения подставляются только в host-side поля; `$` внутри гостевых
`run:`-шагов рецептов разворачивает shell гостя. Секреты — не через `.env`:
подставленное значение видно в `compose config`; токены — через
`vmcrate secret set/push`.
