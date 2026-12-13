# ROADMAP — vmcrate 0.2

План развития vmcrate: семь пробелов CLI, семь фич, три фазы работ + финал.
Документ рабочий: статусы обновляются в таблице раздела 5 по мере реализации.

Правила работ: fail-closed в безопасности; единственный OS-шов —
`src/platform.rs`; `commands/` — тонкие адаптеры, логика живёт в доменных
модулях; перед каждым коммитом `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test`; комментарии и
CLI-строки — на английском.

## 0. Карта пробелов

| # | Фича | Уже есть | Чего не хватает |
|---|------|----------|-----------------|
| 1 | Несколько каталогов | `.mounts` многострочный; `up` строит `--dir=` на каждый маунт; `create --mount` повторяемый | `mount add` — один путь за вызов; нет проверки коллизий алиасов; `remove` только по host-пути |
| 2 | Секреты в гостя | секреты запрещаются в маунтах (deny/warn/sanitize) | механизма доставки нет: в гостя попадает только ssh-ключ (`keyinstall`) |
| 3 | Compose | нет | декларативная оркестрация нескольких VM одним файлом |
| 4 | Выбор ОС гостя | `--os` при `create`; `platform::GuestOs` | баг: `create --os linux` без `--image` клонирует macOS-образ и пишет `OS=linux`; per-OS дефолтных образов нет; нет команды `os` |
| 5 | Доустановка | raw `exec` | идемпотентный провижининг: шаги, маркеры, авто-прогон при первом `up` |
| 6 | Логирование | `ui::info/warn`, `ERROR:` из `main`, лог только stdout `tart run` | уровни/таймстемпы/файл лога; audit-trail security-решений; redaction секретов |
| 7 | mac-гость ↔ linux-гость | гости одного хоста видят друг друга по IP (общая NAT-сеть VZ) | нейминг (hosts), оркестрация пары, доверие guest→guest |

Найденные при аудите дефекты:

- `create.rs` берёт `image` и `os` независимо — отсюда баг с `--os linux`;
  лечится per-OS дефолтами образов (фича 4).
- `ssh_key_works` в `start.rs` никак не логирует результат пробы ключа (фича 6).

## 1. Prior art

| Решение | Что это | Вердикт |
|---|---|---|
| [Orchard](https://github.com/openai/orchard) | client-server оркестрация ферм VZ-хостов (RPC, воркеры, планировщик) | избыточен локально, нет per-project файла; later — экспорт проектов в Orchard |
| docker-compose | эталон UX: файл, `up/down/ps/exec/config/logs`, профили, `depends_on` | берём UX; бэкенд — доменные операции vmcrate |
| Vagrant | мульти-VM + провижининг | чужой рантайм, tart только через плагин |

Ниша vmcrate — локальный file-driven compose поверх существующих примитивов
(state, mounts, sshconfig) с profile-моделью под разные ОС гостей.

## 2. Фаза 0 — фундамент

### 2.1 Логирование (фича 6)

Проблема: единственный вывод — `ui::info/warn` и `ERROR:` из `main`; журнал
VM — только stdout `tart run`. Нельзя ответить, почему маунт не применился,
когда и что пушлось в гостя, что делал compose.

Решение — два слоя вывода:
- user-plane: `ui::` без изменений (`[vmcrate] …` на терминал);
- operator-plane: крейты `tracing` + `tracing-subscriber` + `tracing-appender`.

CLI: `-v/--verbose` (INFO→DEBUG), `-q/--quiet` (WARN+ERROR), `RUST_LOG`
поверх флагов; инициализация в `main.rs` после парсинга аргументов.

Приёмники:
- stderr через `tracing_subscriber::fmt` (не ломает пайпы вроде `vmcrate ip`);
- файл: дневная ротация `$STATE_DIR/logs/vmcrate-YYYY-MM-DD.log`, retention
  14 дней (чистка при каждом запуске — маленькая функция в `fsx.rs`);
- audit: отдельный слой `$STATE_DIR/logs/audit.log`, плоские строки
  `timestamp event subject detail` (`jiff` уже в deps): `mount_allowed`,
  `mount_denied` (+причина), `secret_set`, `secret_pushed`,
  `provision_step_done`, `provision_step_failed`, `compose_up`, `vm_started`,
  `vm_stopped`, `vm_removed`, `vm_remove_failed`.

Spans: корневой на команду, вложенный `vm = NAME` на операции с VM.

Redaction (заготовка фичи 2): `SecretRegistry` в новом `secrets.rs` (пока
пустой) — зарегистрированные значения заменяются на `***` во всём
tracing-выводе; юнит-тест: строка лога не содержит значение.

Файлы: новый `src/logging.rs` (`init`, `audit`); вызовы в `security.rs`
(allowed/denied), `main.rs` (init), точечные spans в `commands/`.

Тесты: юниты redaction и retention; интеграционный — запрещённый `mount add`
оставляет `mount_denied` в audit.log.

### 2.2 Выбор ОС гостя (фича 4)

Проблема: `create --os linux` без `--image` клонирует дефолтный macOS-образ
и пишет `OS=linux` — VM не соответствует своей конфе.

Решение:
- config.toml / env (`IMAGE_MACOS`, `IMAGE_LINUX`):
  ```toml
  [image]
  macos = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
  linux = "ghcr.io/cirruslabs/ubuntu:latest"
  ```
  Каталог проверенных образов: cirruslabs/linux-image-templates.
- `create`: есть `--os`, нет `--image` → per-OS дефолт; заданы оба и имя
  образа из известного каталога другого семейства → warn (надёжная детекция
  невозможна, но частый случай — cirruslabs-имена — покрываем).
- `vmcrate os list` — каталог ОС: guest os → дефолтный образ, rosetta,
  статус (`windows: reserved`); per-VM факты (`OS`/`BASE_IMAGE` из `.conf`)
  показывает `vmcrate info <vm>`.
- Смена ОС существующей VM невозможна (ОС — свойство образа, из которого
  клонировался диск) — фиксируем в `info` и README: нужна другая ОС —
  создавайте новую VM.

Файлы: `config.rs` (RawConfig/resolve), `commands/os.rs`, плечи в `cli.rs` /
`commands/mod.rs`.

Тесты: юнит resolve per-OS дефолтов; интеграционный — `create --os linux`
тянет именно linux-образ (проверка calls.log шима).

## 3. Фаза 1 — данные в гостя

### 3.1 Маунты: полировка (фича 1)

- `mount add PATH[:ALIAS][:ro][:sanitize]...` — несколько путей одним
  вызовом; парсер `parse_mount_specs` переезжает из `create.rs` в доменный
  `mounts.rs` (DRY: один синтаксис у `create` и `add`).
- Дубль алиаса → понятная ошибка до записи `.mounts` (сейчас tart получил бы
  два `--dir` с одинаковым именем).
- `mount <vm> remove --alias work` — удаление по алиасу (host-путь после
  переезда каталога не канонизируется — запись невозможно удалить).
- Compose-маунты (фаза 2) используют тот же домен.

Тесты: multi-add одним вызовом, отказ дубля алиаса, remove по алиасу.

### 3.2 Секреты (фича 2)

Проблема: секреты в маунтах запрещены (и правильно), но гостю нужны рабочие
токены (npmrc, GH-токен для приватных репо). Сейчас — только вручную через ssh.

Решение — домен `secrets.rs` + команда:

```text
vmcrate secret set    <vm> <NAME>         # значение из stdin (никогда не argv)
vmcrate secret setf   <vm> <NAME> <file>  # из файла (*.pem, *.npmrc)
vmcrate secret list   <vm>                # только имена и размеры
vmcrate secret rm     <vm> <NAME>         # с хоста и из гостя
vmcrate secret push   <vm> [--name N]     # доставка в гостя (scp)
vmcrate secret wipe   <vm>                # удалить всё из гостя
```

Хост: `$STATE_DIR/secrets/<vm>/<NAME>` 0o600 через `fsx::write_atomic`.
Каталог вне `ALLOWED_MOUNT_ROOTS` → политика не пустит его как маунт; плюс
явная проверка в `security::check_mount` (fail closed).

Гость: `~/vmcrate-secrets/<NAME>`, chmod 600; путь фиксируется в `platform.rs`
(`guest_secrets_dir()`), не хардкодится в командах.

Инварианты: значение никогда не в argv (stdin/scp по файлу), не в логах
(redaction из 2.1), в audit — имя и размер. Нет ключа в госте → ошибка с
подсказкой `vmcrate keyinstall`; push падает — отчёт по каждому секрету.

Тесты: шим scp пишет в calls.log без значения; права 0600; монтирование
secrets-каталога отвергается политикой.

### 3.3 Провижининг / доустановка (фича 5)

`vmcrate provision <vm> [--script PATH] [--force] [--only N|slug]`:
- шаги объявляются в compose (`provision = [...]`) или разово `--script`;
- исполнение `ssh user@ip /bin/sh -s < script` (BatchMode; без ключа —
  подсказка `keyinstall`; expect не нужен);
- идемпотентность: маркер `$STATE_DIR/provisioned/<vm>/<NN>-<slug>.done`
  (sha256 скрипта, timestamp); повторный прогон пропускает выполненное,
  `--force` перезапускает;
- вывод шага → `logs/<vm>.provision.log`; шаг упал → fail fast, маркера нет,
  audit `provision_step_failed`;
- окружение шага: `VMCRATE_VM_NAME`, `VMCRATE_VM_IP`, загруженный env из
  запушенных секретов (3.2);
- авто-прогон: `up` запускает pending-шаги только при `auto_provision = true`
  в compose (по умолчанию выключено — явность важнее магии).

Тесты: шим ssh фиксирует команды/коды; маркеры skip/force; отсутствие ключа.

## 4. Фаза 2 — compose и сеть

### 4.1 Compose (фича 3)

Файл `vmcrate-compose.yaml` (YAML — конвенция docker-compose; переопределяется
`-f`, также ищется `.yml`):

```yaml
settings:
  prefix: myproj-            # имена VM: myproj-<name>

vm:
  - name: mac-builder        # → myproj-mac-builder
    os: macos                # macos | linux | windows(reserved)
    image: ghcr.io/cirruslabs/macos-tahoe-base:latest  # иначе per-OS дефолт (2.2)
    cpu: 8
    memory_mb: 8192
    disk_gb: 80
    mounts: ["../project:work:sanitize", "../docs:docs:ro"]
    secrets: [NPM_TOKEN]     # 3.2
    provision: [bootstrap/01-tools.sh]  # 3.3
    links: [linux-runner]    # 4.2
    auto_provision: true
  - name: linux-runner
    os: linux
    provision: [bootstrap/02-apt.sh]
```

Команды:

```text
vmcrate compose config               # валидация + эффективная конфигурация
vmcrate compose pull                 # пре-пулл образов
vmcrate compose up [--profile p]... [--vm name]... [--no-provision] [--keep-going]
vmcrate ps                            # все песочницы (docker ps) — ps внутри compose удалён
vmcrate compose stop | down          # down = stop + rm (+ meta, ssh-config)
vmcrate compose exec <vm> <cmd>      # делегация в exec
vmcrate compose logs <vm>            # хвост logs/<vm>.log
vmcrate compose net status|sync      # 4.2
```

Механика: домен `compose.rs` валидирует файл и запускает те же доменные
операции, что `create`/`up` (не адаптеры!); порядок — топологический по
`depends_on`; ожидание IP параллельно (`std::thread`); профили: VM без
профиля стартует всегда, с профилем — только при `--profile`; `windows`
валидируется, на macOS-хосте `up` даёт «not supported yet» — файл шарится
между командами с разными хостами; отказ VM — abort, `--keep-going` продолжает.

Файлы: `src/compose.rs` + `src/commands/compose.rs`.

Тесты: depends_on порядок, `ps`/`down` чистят оба VM и ssh-config,
windows-запись падает только при `up`.

### 4.2 mac-гость ↔ linux-гость (фича 7)

Мотивация: nested-virt в Virtualization.framework фактически нет
([tart#701](https://github.com/openai/tart/discussions/701)) — Linux-VM внутри
macOS-гостя не поднять. Рабочий паттерн: две братские VM на одном хосте
(macOS для Apple SDK, Linux для контейнеров), которые общаются между собой.
Tart уже даёт общую NAT-сеть: гости видят друг друга по IP (192.168.64.0/24).
Нет — имён, оркестрации, доверия.

1. Имена. `links = [...]`: после `up` обоих VM vmcrate синхронизирует
   managed-блок `/etc/hosts` каждого связанного гостя (подход `sshconfig.rs`):
   `192.168.64.5 myproj-mac-builder.vmcrate.local`. Sudo — через
   `run_expect_ssh` (пароль в `.conf`) либо BatchMode, если sudo без пароля.
2. Видимость. `compose net status` — таблица VM → IP → peers → hosts-синк;
   `compose net sync` — ре-синк после смены DHCP-lease.
3. Доверие (опционально). `vmcrate net pair <a> <b>`: keypair живёт на хосте,
   публичная часть — в `authorized_keys` B; `--push-key` (осознанный) копирует
   приватный ключ в гостя A (0600, риск документируется); `net unpair` чистит.

Файлы: `src/net.rs`, `src/commands/net.rs`, `GuestOs::guest_hosts_path()`
в `platform.rs`.

Тесты: шим фиксирует hosts-команды; блок идемпотентен; pair/unpair чистит
authorized_keys.

## 5. Фазы и приёмка

> **Статус: реализовано полностью (0.2).** Фаза 0 ✓ (2.1, 2.2), фаза 1 ✓
> (3.1, 3.2, 3.3), фаза 2 ✓ (4.1, 4.2), финал ✓ (README/ARCHITECTURE
> обновлены, гейты зелёные: fmt + clippy -D warnings + 92 unit + 58
> интеграционных + гейт-E2E (реальный Tart)
> интеграционных тестов на шимах). Решение владельца: compose-файл — YAML
> (`vmcrate-compose.yaml`, конвенция docker-compose); глобальный конфиг
> остаётся TOML (bash-парити). Дополнение 0.2.1: `.env`-интерполяция
> (`${VAR}`, `:-`/`-`/`:?`/`?`, `$$`, вложенные дефолты; приоритет
> shell > .env > дефолт; `--env-file`) — модуль `envfile.rs`, host-side
> поля обоих YAML-файлов; `run:` рецепты остаются гостевыми.
>
> **Дополнение 0.3 — внешний API + бекенды на платформенном уровне** (по
> образцу архитектуры gogpu/wgpu, «If implementation CAN be hidden — it MUST
> be hidden»): `lib.rs` — публичный корень крейта, `api.rs` — внешний VM-API
> (единственная точка входа домена в гипервизор), `backends/mod.rs` — HAL
> (трейт `Backend` + `BackendKind` + fail-closed `select()`),
> `backends/tart.rs` — реализация над CLI tart. Выбор бекенда — ключ
> `BACKEND` в конфиге; `avf`/`qemu` зарезервированы (парсятся, падают на
> первом вызове — паттерн `--os windows`). Имя крейта и бинаря — `vmcrate`:
> нейтральное к гипервизору и свободное от конфликтов с другими CLI.
> Легаси-имён не хранится: state — `~/.vmcrate`, конфиг —
> `~/.config/vmcrate/config.toml`, compose-файл — `vmcrate-compose.yaml`,
> маркеры — `vmcrate-managed`, теги пары — `vmcrate-pair`, суффикс hosts —
> `.vmcrate.local`, гостевые секреты — `~/vmcrate-secrets`; env-префиксы
> рецептов — `VMCRATE_*`. Гейты: fmt + clippy -D warnings + 108 unit +
> 61 cli + 16 security + 1 гейт-E2E. Мутационный прогон нового слоя
> (`api.rs`, `backends/`): 101 мутант — 0 пропущенных (90 caught,
> 7 timeouts — детект через замедление `up`, 4 unviable; 2 эквивалента
> `Default::default()` ≡ `BackendKind::Tart` задокументированы и исключены).
>
> **Дополнение 0.4 — security-инвентаризация.** cargo-deny (RustSec):
> advisories ok; джоба `advisories` добавлена в CI. Закрыты поверхности
> инъекций: имена VM / алиасы маунтов / SSH_USER проходят белый список
> (буквы, цифры, `_.-`) на границе (`Ctx::normalize_name`, `create`,
> `build_recipe`, `compose::validate`, `add_mount`) — path traversal в
> state-каталоге и shell-инъекции в госте невозможны; значения `.conf`
> обязаны быть одной строкой без control-символов (нельзя подделать
> ключи через `\n`); пароль больше не встраивается в expect-скрипт —
> уходит через окружение (`$env(VMCRATE_EXPECT_PASS)`), remote-команда
> Tcl-экранируется. Тесты: 5 интеграционных в security-сьюите (traversal,
> метасимволы, out-of-band пароль, инвариант `-i`+`IdentitiesOnly`),
> unit-матрицы валидаторов и границы длин. Мутационный прогон
> `security.rs` + `ssh.rs`: 70 мутантов — 68 caught, 0 missed, 2 unviable
> (после закрытия 6 граничных/scan-пропусков тестами).
>
> **Дополнение 0.5 — де-bash + мультиязычность.** Поддержка `config.sh`
> удалена: TOML — единственный формат конфига, env-переменные получили
> пространство `VMCRATE_*` (`VMCRATE_BACKEND`, `VMCRATE_STATE_DIR`, …).
> Введён Symfony-style i18n (`src/i18n.rs`): каталоги en/ru с точечными
> ключами и `%плейсхолдерами%`; локаль = `VMCRATE_LOCALE` / `locale` в
> конфиге > `LANG`; неизвестная локаль — fail-closed. Пилотная миграция:
> init/create/up/stop/destroy/keyinstall. README теперь в двух версиях
> (`README.md` — английский, `README.ru.md` — русский). Мутационный прогон
> `i18n.rs`: 74 мутанта — 74 caught, 0 missed (после закрытия 20 arm-delete
> пропусков тестом полного каталога ALL_KEYS). Гейты: fmt + clippy -D warnings
> + 114 unit + 62 cli + 16 security + 1 гейт-E2E = 193 теста.

| Фаза | Содержимое | Приёмочные критерии |
|---|---|---|
| 0 | 2.1 логирование, 2.2 os/образы | `-v/-q/RUST_LOG` работают; audit.log пишет `mount_denied`; `create --os linux` пуллит linux-образ; gates зелёные |
| 1 | 3.1 маунты, 3.2 секреты, 3.3 провижининг | multi-add одним вызовом; секреты 0600 по обе стороны и вне argv/логов; provision идемпотентен |
| 2 | 4.1 compose, 4.2 links/net | compose поднимает пару mac+linux; hosts-блоки в обоих гостях; `down` чистит всё |
| финал | README + ARCHITECTURE | документация = CLI; покрытие ≥85% сохранено |

Non-goals: windows-бэкенд (резерв `--os`); daemon/supervisor; интеграция с
Orchard; шифрование секретов на хосте (state dir уже 0600; keychain —
отдельное решение).

Открытые вопросы:
1. Секреты: только файлы или также env-файл на VM? (предложение: файлы в v1,
   `secret push --as-env` — производный формат).
2. Compose: нужен ли хук `post_up` на хосте (сейчас провижининг только в гостях)?
3. Параллельный старт >2 VM в v1 (потоки уже заложены) — нужен ли лимит?
>
> **Дополнение 0.6 — compose: возврат к docker-конвенциям.** Первичное имя
> команды мульти-VM проектов — `compose` (как в docker compose, который знают
> все); поверхность `config|pull|up|ps|stop|down|exec|logs|net` сохранена.
> Кратко жившее имя `stack` удалено без алиаса — `vmcrate stack` теперь
> честная ошибка «unknown command» (тест `stack_is_no_longer_a_command`);
> рабочие конфликты с docker отсутствуют: подкоманда неймспейсована бинарём,
> а файл называется `vmcrate-compose.yaml` и не может быть спутан с чужим
> `compose.yaml`. Модули: `src/compose.rs`, `src/commands/compose.rs`.
>
> **Дополнение 0.7 — одиночная VM: docker-глаголы.** Для симметрии с
> `compose` (docker compose) одиночная поверхность выровнена на docker:
> `up`→`start`, `list`→`ps`, `destroy`→`rm` — без алиасов; те же глаголы
> 1:1 читаются и в tart (`run`/`list`/`delete`), так что маппинг на бекенд
> очевиден. Добавлен одиночный `logs <имя>` (docker logs); `compose logs`
> теперь делегирует в него же (DRY). Audit дополнен `vm_started`,
> `vm_stopped`, `vm_removed` и `vm_remove_failed` — `rm` проверяет
> фактическое удаление и не пишет ложный audit. Гейты: 114 unit + 64 cli +
> 16 security + 1 гейт-E2E.
>
> **Дополнение 0.8 — ps глобальный + шов под Vetu.** `compose ps` удалён:
> список VM — глобальная операция (`vmcrate ps`, эквивалент `docker ps`);
> проектные VM видны в нём же, удалённая VM исчезает из таблицы целиком
> (docker-семантика). `BACKEND=vetu` распознаётся как зарезервированный вид
> (openai/vetu — tart-образная виртуализация на Linux-хостах, Cloud
> Hypervisor; дефолты admin/admin, стейт `~/.vetu/`): Linux-хосты смогут
> шарить конфиги, реализация придёт в `backends/` через тот же трейт.
>
> **Дополнение 0.9 — паритет глаголов с VM-инструментами.** Сверка CLI-
> поверхностей: docker, tart (снято с 2.42.0), vetu, limactl, multipass,
> vagrant, VBoxManage, podman machine, colima. Общее ядро у всех —
> create/launch, start/run, stop/halt, rm/delete/destroy, ps/list/status,
> exec/shell/ssh и pull; vmcrate покрывает его docker-именами целиком.
> Из ядра недоставал один глагол — `restart` (docker, lima, multipass,
> vagrant-reload, colima): добавлены `vmcrate restart <имя>` (остановленную
> VM просто запускает, gui-режим сохраняется) и `compose restart`.
> Остальные совпадения частичные и сознательно не зеркалятся: info/status
> (покрыт ps; per-VM — кандидат на будущее), cp/transfer/copy, snapshots,
> rename (упражнение), suspend/pause, prune, push/import/export — вне рамок
> песочниц. Шов под Linux-хосты: BACKEND=vetu распознаётся и fail-closed
> (см. 0.8). Попутно починен шим tart stop: pkill точечно по имени VM
> (якорь ERE), а не по общему пути — раньше stop одной VM убивал runner'ы
> всех песочниц теста. Гейты: 114 unit + 66 cli + 16 security + 1 гейт-E2E
> = 197 тестов.
>
> **Дополнение 0.10 — приведение к общему виду.** Поверхность сведена к
> глаголам общего ядра из матрицы 0.9 плюс доменные расширения:
> - `gui`/`headless` (не глаголы ни у кого) свернуты в `restart --gui` /
>   `restart --headless` — переключение режима экрана и есть рестарт
>   (tart не умеет прицепить окно к работающей headless-VM); чистый
>   `restart` перезапускает всегда, явный флаг на VM уже в этом режиме —
>   no-op; `mode.rs` удалён, логика переехала в `restart.rs`;
> - добавлен `info <vm>` — per-VM глагол ядра (info/status/inspect есть у
>   6 из 9 инструментов): os, image, state, ip, cpu/mem/disk, mounts,
>   secrets, шаги provision; `os show <vm>` удалён как дубликат;
> - добавлен `cp` — копирование хост↔гость (docker cp синтаксис
>   `vm:путь`, 5 из 9 инструментов имеют cp/transfer/copy); гостевой путь
>   идёт отдельным аргументом scp — без shell, метасимволы инертны;
> итог: `init create start restart stop rm ps logs info exec ssh keyinstall
> cp ip pull sync mount secret provision os net compose build` — 23 команды,
> каждая либо из общего ядра, либо vmcrate-домен.
>
> **Дополнение 0.11 — портативность хостов (аудит фактами).** Хост и гость
> различаются: сегодня macOS-гость и Linux-гость поддержаны, Windows-гость
> зарезервирован; но ХОСТ у CLI один — macOS. Кросс-компиляционный аудит
> (`cargo check --target`, без линковки):
> - `x86_64-unknown-linux-gnu`: **0 ошибок** — `std::os::unix` валиден и на
>   Linux, бинарник собирается; все операции честно падают в fail-closed
>   (`backend 'tart' not found`), гипервизора на Linux-хосте пока нет;
> - `x86_64-pc-windows-gnu`: не собирается — 6 мест с `std::os::unix`
>   (fsx.rs ×2, logging.rs, secrets.rs, backends/tart.rs и backends/vetu.rs — CommandExt,
>   commands/remote.rs — ExitStatusExt) + runtime: `expect` (нет на Windows),
>   BSD-синтаксис `ps`, `pkill`.
> План Linux-хоста: бекенд Vetu (зарезервирован, BACKEND=vetu fail-closed;
> openai/vetu — Cloud Hypervisor, tart-подобный CLI) → реализация HAL,
> Linux-список системных зон в platform.rs, procps-синтаксис ps.
> План Windows-хоста: cfg-швы на 6 unix-мест (режимы файлов → no-op или
> ACL), замена expect, бекенд qemu (зарезервирован). До реализации — README
> честно требует macOS 13+.

## 7. Linux-хост — план реализации (Vetu backend)

Открытый ИИ-инструмент для Linux-хостов — **openai/vetu** (Cloud Hypervisor,
«Vetu builds on the success of Tart»): `vetu clone <image> <name>`,
`vetu run <name>`, `vetu ip <name>`, дефолтный гость `admin`/`admin`,
состояние в `~/.vetu/` (образы в `~/.vetu/vms/`, пулл — в `~/.vetu/cache/OCIs/`),
сети NAT (gVisor) / `--net-bridged` / `--net-host`. BACKEND=vetu уже
распознаётся и fail-closed (см. 0.8).

Этапы (статус: 1 — открыт, нужен Linux-хост/раннер; 2–4 — выполнены в этой
итерации на shim-контракте; 5–7 — частично, см. пометки):

1. **Аудит argv-контракта** (нужен Linux-хост или CI-раннер): `vetu --help`
   и по каждому сабкоманду — фиксируем точные флаги `run` (headless/graphics,
   cpu/memory/disk), наличие `exec`, `pull`, `set`, маунтов хост↔гость
   (в README не упомянуты — проверка обязательна) и поведения `list`.
   → Частично выполнен по исходникам (internal/command/*: run принимает
   только `--net-*`/`--device`; set — `--cpu/--memory/--disk-size`; list —
   `-q` и `--format json`; `exec` отсутствует). Остаток: live-прогон на
   Linux-хосте.
2. **Шим vetu в tests/common** — по образцу шима tart: логирует вызовы,
   `FAKE_*`-переменные для аварийных веток; все argv-контракты нового
   бекенда покрываются тестами на macOS (проверялось этим же способом для
   tart). → **Выполнено** (`VETU_SHIM`, 2 интеграционных теста).
3. **`backends/vetu.rs`** — реализация трейта `Backend` (kind + 18 операций):
   маппинг доменных операций на vetu-глаголы; `build_run_args` — vetu-диалект
   флагов; всё через `crate::api`, команды не меняются вообще.
   → **Выполнено** (run args — только имя; ресурсы через `set`; capability-
   policy gui/mounts/rosetta — в `api::build_run_args`/`guest_supported`).
4. **`platform.rs`** — Linux-варианты: список системных зон (`/etc`, `/usr`,
   `/boot`, `/var`, `/opt`, `$HOME`…), procps-синтаксис `ps -eo args=`
   вместо BSD `ps -axo command=` (уже за швом run_mode_from_ps), гостевые
   пути маунтов — по результатам этапа 1. → Зоны уже были; **ps-шов
   добавлен** (`platform::ps_cmd_args`).
5. **Политика ОС**: Cloud Hypervisor запускает только Linux-гостей —
   `create --os macos` на vetu-хосте → честный fail-closed; per-OS дефолт
   на Linux — единственный (ubuntu/linux-image-templates).
6. **CI** — джоба linux (`cargo check/clippy/test --target`);
   smoke на vetu — при наличии раннера, иначе остаётся гейтом
   (`VMCRATE_E2E=1` с TART_BIN-подменой на vetu). → **Выполнено**: job
   `test-linux` (ubuntu-latest: fmt/clippy/tests+security).
7. **Доки** — README Platforms, USER_CASES: Linux-вариант UC-01/UC-04.

## 8. Windows-хост — TODO (без сроков)

- [ ] cfg-швы на 7 unix-мест: `fsx.rs` (DirBuilderExt/OpenOptionsExt,
      PermissionsExt), `logging.rs` (OpenOptionsExt), `secrets.rs`
      (PermissionsExt), `backends/tart.rs` и `backends/vetu.rs` (CommandExt),
      `commands/remote.rs` (ExitStatusExt) — режимы файлов на Windows либо
      no-op, либо ACL;
- [ ] замена `expect` (нет на Windows): sshpass-аналоги не помогают —
      вариант: pssh/plink либо ключ из коробки + локальный агент;
- [ ] procps-независимый способ получить cmdline процессов
      (`wmic`/`Get-CimInstance`/`/proc`-аналог);
- [ ] пути и зоны: `%USERPROFILE%`, системные зоны Windows (`C:\Windows`,
      `Program Files`, реестр недоступен по пути — только ФС);
- [ ] бекенд: reserved `qemu` (HAXM/WHPX) — или Hyper-V через
      отдельный бекенд; windows-гость остаётся reserved до отдельного
      решения.
