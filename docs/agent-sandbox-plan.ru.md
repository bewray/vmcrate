# План агентской песочницы для `vmcrate`

**Статус:** предложение для архитектурного обсуждения; ни один пункт ниже не означает готовую функцию или принятое продуктовое решение.
**Срез исходного состояния:** рабочее дерево и документация на 2026-12-11.
**Цель:** довести существующий Tart/Vetu-ориентированный менеджер ВМ до удобного workflow запуска кодового агента в отдельном Linux guest, сохраняя явные границы безопасности и не выдавая прототипы за поддержку.

## Краткое решение

Предлагаемый вертикальный MVP: **macOS ARM64 host + Tart + Linux ARM64 guest + OpenCode**. Codex и Claude рассматриваются как последующие адаптеры того же agent contract, а не как обязательные зависимости первого пути. Текущие Tart и Vetu workflows, VM metadata, backend routing и CLI сохраняются. Новый workflow будет оркестрировать создание/подготовку VM, проверку готовности, запуск процесса агента и сессию.

Работу разделить на две продуктовые ступени:

1. **Functional alpha:** воспроизводимое создание и удаление гостя, bootstrap, foreground/background сессия агента, приватная рабочая копия проекта, экспорт и контролируемое применение diff. Это удобная среда для доверенного агента; alpha не обещает защиты от вредоносного агента или гостевого root.
2. **Safe beta:** отдельный gate после доказательства host-enforced egress policy и brokered credentials. До этого нельзя заявлять, что агент не может обойти сетевые правила из guest root, получить произвольный host credential или эксфильтровать секреты. Недоказуемость сетевого enforcement на Tart ведёт к отдельному gateway transport/backend проекту или сужению обещания, а не к подмене контроля правилами внутри гостя.

Предложенная команда `vmcrate run --agent opencode --workspace . --name project` и связанные команды являются только контрактными набросками. До реализации исполнитель должен проверить отсутствие конфликтов, согласовать позиционность/алиасы и пользовательский workflow с архитектором. Существующие команды VM сохраняют значения и поведение.

## Фактическая база и границы утверждений

- `vmcrate` уже поддерживает Tart и Vetu как отдельные backend adapters; их metadata и маршрутизация должны остаться совместимыми. OpenVMM сейчас fail-closed прототип, а не рабочая runtime опция. Состояние см. в [проектных соглашениях](project-conventions.md), [implementation plan](implementation-plan.md) и [release review](release-review.md).
- На macOS ARM64 есть ограниченный OpenVMM direct-boot/RPC PoC для Linux ARM64: команда в serial shell выполнилась, а минимальный профиль загрузился. Это не интеграция в продукт, не тест SSH/agent, не образ с persistent disk и не доказательство скорости или безопасности. См. [PoC report](migration/openvmm/poc-report.md) и [minimal profile](migration/openvmm/minimal-profile-poc.md).
- NVX обсуждается как отдельный optional provider для Linux/Windows; никаких утверждений о macOS поддержке из текущих материалов не следует. Он не входит в MVP.
- Текущий `start` ждёт IP; `exec` принимает аргументы и прокладывает их через SSH; текущий Docker socket forwarding даёт гостю доступ к host daemon с эквивалентной властью root и не является private Docker engine. См. [CLI](../src/cli.rs), [docker report](docker-completion-report.md).
- Windows product support вне MVP. В плане отдельно указываются **host OS**, **guest OS**, **VM backend** и **workload profile**. «Linux host», «Linux guest», Tart/Vetu/OpenVMM и Docker/agent profile не являются взаимозаменяемыми понятиями.
- Официальные продукты используются как цели сравнения UX и границ, а не доказательство эквивалентной реализации: [Docker `sbx run`](https://docs.docker.com/reference/cli/sbx/run/), [Docker Sandbox security defaults](https://docs.docker.com/ai/sandboxes/security/defaults/), [NVIDIA OpenShell policy overview](https://docs.nvidia.com/openshell/latest/how-it-works/policies/overview), [OpenShell first agent](https://docs.nvidia.com/openshell/latest/about/run-your-first-agent).

## Архитектурные инварианты

1. **Tart/Vetu остаются рабочими.** Новые таблицы состояния и команды добавляются аддитивно; старые metadata читаются с backward-compatible defaults. OpenVMM остаётся выключенным, пока собственные lifecycle, guest transport, диски, сеть и security gates не пройдены.
2. **Backend capability до side effect.** Проверить комбинацию host/backend/guest/capability до создания VM, записи metadata, открытия портов или копирования credential. Неподдержанное — явная ошибка, не тихий no-op.
3. **Никакого смешения осей.** Backend определяет механизм VM; guest OS — доступный userland; host OS/архитектура — локальные возможности; workload profile — agent/toolchain/runtime и политика.
4. **Единая orchestration над существующими VM-командами.** `run` координирует create/bootstrap/ready/agent, но не переопределяет semantics `create`, `start`, `ssh`, `exec`, `stop`, `rm`.
5. **Явная граница команд.** Команда в госте передаётся как argv в выделенном протоколе. Shell запускается только при явном выборе режима и корректном кодировании скрипта; конкатенация argv в shell-строку запрещена.
6. **Надёжность перед удобством.** Состояние процесса, гостя, сессии, port mappings и credential grants переживает disconnect/restart без ложного статуса «можно attach» и без неучтённых ресурсов.
7. **Режимы доверия названы прямо.** Host Docker socket — отдельно включаемый privileged mode; private Docker daemon — daemon внутри Linux guest. Первый не маскируется под второй.
8. **Текущие host edits неприкосновенны.** Clone/diff/apply не перезаписывает checkout пользователя и не принимает конфликтующие изменения без явного решения.

## Предлагаемый CLI contract (не принят)

Предварительный workflow для обсуждения:

```text
vmcrate run --agent opencode --workspace . --name project
vmcrate attach project
vmcrate workspace diff project
vmcrate workspace apply project
vmcrate port publish project 3000
```

Это только proposal. До фиксации проверить текущие top-level и nested команды, поведение парсинга, `--help`, exit codes и названия ресурсов. Возможны иные spelling/позиционность. `workspace diff/apply` должны явно показывать, чья рабочая копия затронута и какие пути будут изменены. `port publish` должен требовать адрес bind (loopback по умолчанию) либо иметь безопасное однозначное значение по умолчанию.

Контракт `run` обязан определить: когда VM создаётся или переиспользуется; что означает повторный вызов; кто владеет именем; что происходит при ошибке каждого этапа; foreground vs detached; как вывести attach hint; сохранение exit status; как отменить/удалить проект. Ready для `run` означает, что SSH auth, toolchain и выбранный agent действительно доступны, а не только получен IP. Добавить `start --wait` можно как аддитивное расширение, если нужно; legacy `start` сохраняет текущее ожидание IP и существующий смысл.

## Схема компонентов и границ

```mermaid
flowchart LR
  CLI[CLI orchestration] --> Store[Atomic state + per-VM locks]
  CLI --> Adapter[Tart adapter MVP]
  Adapter --> Guest[Linux ARM64 guest]
  CLI --> Workspace[Private task clone]
  Workspace --> Guest
  Guest --> Supervisor[Bounded session supervisor]
  Supervisor --> Agent[OpenCode process]
  Guest --> Egress[Host-enforced egress gateway]
  Egress --> Broker[Credential broker / policy]
  Egress --> Internet[Allowed destinations]
  Guest --> Port[Explicit host loopback TCP forward]
```

Диаграмма целевой формы. На Phase 0 обязательно выяснить, можно ли enforce egress на host-side для VM, чей сетевой интерфейс контролирует Tart. Если нет — граничный компонент Egress нельзя заменить `iptables` внутри guest: нужен отдельный transport/backend, которым host действительно владеет, либо beta scope надо отложить.

## Задачи и фазы

Оценки S/M/L означают относительный объём и неопределённость, не календарный срок. В каждой задаче указан исполнительский контракт: Luna исполнитель владеет названными файлами; архитектурные решения и критерии принимает только root-архитектор. Read-only review выполняет отдельный Luna. Полный интеграционный suite выполняет отдельный Luna-интегратор. Никто из исполнителей не меняет чужие файлы без явной передачи владельца.

### Phase 0 — контракты, state и проверка реализуемости

**Выход:** короткие ADR/контракты для lifecycle, session, workspace, network/credentials; рискованный host network feasibility gate по Tart; согласованный proposal CLI. Это только проектирование и целевые probes, без продуктовых обещаний. Если механизм на Tart пока не доказан, Gate 0 фиксирует отдельный deferred prerequisite, но **не закрывает beta gate** и не разрешает считать egress policy выполненной.

| ID / размер | Владелец / файлы-кандидаты | Вход → результат | Зависимости и приёмка |
|---|---|---|---|
| P0-01 / M | Luna runtime analyst; docs/architecture/** (новый файл по решению архитектора) | Аудит текущих API, `.conf`, state, locks и start/stop → карта операций и ADR с backward compatibility | Прочитать `src/state.rs`, `src/api.rs`, `src/commands/{start,lifecycle}.rs`, существующие тесты. Указать реальные ограничения, state transitions и failure cases; не утверждать наличие lock/reconcile, если его нет. Read-only review отдельным Luna. |
| P0-02 / L, ранний блокирующий gate | Luna network specialist; docs/architecture/network-policy.md (proposal) | Проверяемая схема Tart guest traffic → решение о host-enforced choke point и тестовом прототипе | Обязательно проверить как root в guest пытается менять routes, DNS, IPv6, использовать IP literal, туннель/прокси и обходить guest firewall; доказать, где host режет трафик. Матрица положительных/отрицательных сценариев и доказательства. Если на Tart нельзя принудительно enforce, оформить отдельный gateway transport/backend dependency; guest iptables не засчитывается. Safe beta закрыт до решения. |
| P0-03 / M | Luna CLI analyst; docs/architecture/agent-cli-contract.md (proposal) | Текущая clap surface → вариант команд `run/attach/workspace/port` | Указать коллизии, UX, повторный run, idempotence, ошибки/коды выхода, legacy `start` сохранён. Архитектор принимает contract до implementation. |
| P0-04 / M | Luna security analyst; docs/architecture/threat-model.md (proposal) | Trust boundaries → угроза exfiltration, host filesystem, guest root, creds, daemon | Разделить trusted alpha и safe beta; attacker может иметь guest root и произвольный код. Threat model определяет доказуемые запреты и known bypasses. Read-only review отдельным Luna. |
| P0-05 / S | Luna documentation owner; docs/agent-sandbox-plan.ru.md (этот план — владелец только при отдельном запросе) | Этот план + решения P0 → gap/decision register | В текущей реализации не редактировать этот план без передачи владельца. Архитектор собирает вопросы в отдельный ADR/register; unknowns не объявлять решёнными. |

**Gate 0:** architecture contract согласован; host-side network enforcement доказан на целевом Tart пути либо явно вынесен в отдельный prerequisite; нельзя начать safe-beta реализацию на основании только guest policy.

### Phase 1 — исправление lifecycle и командного протокола

**Выход:** VM операции можно безопасно композиционно вызывать из `run`, не теряя причин ошибок, metadata и состояния ресурсов.

| ID / размер | Владелец / файлы-кандидаты | Результат | Проверяемые условия |
|---|---|---|---|
| P1-01 / M | Luna SSH owner; `src/ssh.rs`, отдельные unit/integration tests | Исправить границу argv: OpenSSH собирает remote command из аргументов, поэтому нужна протестированная схема quoting/encoding или протокол передачи аргументного вектора | Настоящий локальный SSH server/disposable guest с argv echo и argv, содержащим пробелы, кавычки, `$`, newline, Unicode, пустую строку и ведущий `-`. Один shim, который принимает прежний argv, не считается. Отдельно shell script mode с явным флагом. |
| P1-02 / M | Luna lifecycle owner; `src/commands/lifecycle.rs`, `src/commands/stop.rs` если разделён | Stop ждёт подтверждённого завершения или возвращает timeout/error; metadata, pins и runtime resources удаляются только по подтверждённому исходу | Ошибка stop/timeout сохраняет данные для диагностики/reconcile. Успех подтверждён backend status или надёжным признаком. Повторная команда безопасна. Mock adapter проверяет все переходы; live Tart отдельно. |
| P1-03 / M | Luna start owner; `src/commands/start.rs`, `src/commands/restart.rs` | Running VM preflight до создания ресурсов/синхронизации; повторный start не оставляет лишний forward/socket | Ошибочная metadata, отсутствующий SSH key, зависший гостевой SSH и конфликт ресурса ведут к явным ошибкам/cleanup. Legacy start по-прежнему возвращает IP после текущего readiness уровня. |
| P1-04 / L | Luna state owner; `src/state.rs`, `src/config.rs`, state tests | Межпроцессный lock и атомарный read-modify-write schema с backward compatibility | Lock hierarchy фиксирует порядок global config/runtime lock → per-VM locks в стабильной сортировке ID; composition не захватывает рекурсивно уже удерживаемый lock. Не держать lock через интерактивную сессию. Crash между tmp write/fsync/rename, конкурирующие `start/stop/rm/run`, stale lock и partial metadata покрыты. Crash recovery/reconcile не удаляет неизвестные ресурсы молча. |
| P1-05 / M | Luna lifecycle owner (отдельно от P1-04); команды сигналов/session | Terminal signals, deadline и cancellation приводят к bounded cleanup | SIGINT/SIGTERM, таймаут create/bootstrap/ssh, процесс-родитель умер. Ошибки cleanup сохраняются и видны в status. `error` отличать от `unknown`/unreachable health. |
| P1-06 / M | Luna SSH security owner; `src/ssh.rs`, `src/sshconfig.rs` и отдельные tests | Изолированный managed SSH invocation для agent control path: `-F none`/эквивалент и безопасные explicit options | Текущий host `~/.ssh/config` может влиять на ProxyCommand, ForwardAgent и прочие настройки. Тест с вредоносным user config доказывает, что agent path не наследует их. Не ломать обычный user-facing `vmcrate ssh` shortcuts без отдельного compatibility решения; профиль и вызовы изолировать. Проверить host-key pinning и forwarding rights. |
| P1-07 / M | Luna reviewer, read-only | Независимо проверить argv protocol, lock graph, SSH config isolation и lifecycle matrix | Ревью не меняет код. Исправления — отдельный узкий task с новым владельцем/файловым контрактом. |

### Phase 2 — воспроизводимый guest, bootstrap, `run` и shell

**Выход:** functional alpha для ручного доверенного использования на macOS ARM64/Tart/Linux ARM64.

| ID / размер | Владелец / файлы-кандидаты | Результат | Приёмка |
|---|---|---|---|
| P2-01 / L | Luna image owner; bootstrap manifest/scripts, `src/provision.rs` только при необходимости | Версионированный минимальный Linux ARM64 guest profile: SSH, базовые build tools, agent runtime | Все версии и artifacts pinned/digests; build воспроизводим и проверяет provenance/license; cache имеет явную очистку, которая не удаляет пользовательские данные. Старт/SSH auth проверены на live Tart. |
| P2-02 / M | Luna agent adapter owner; новый `src/agents/opencode.rs` (предложение) | Registry/contract agent: install/check/version/invoke; OpenCode первым | argv передаётся напрямую; environment allowlist; рабочий каталог задан; stdout/stderr/exit code отдельно. Codex/Claude следуют тому же интерфейсу после отдельного security/licensing review, не подключаются скрыто. |
| P2-03 / L | Luna run orchestrator owner; новый `src/commands/run.rs`, `src/cli.rs` (только если contract принят) | `run` оркестрирует create/bootstrap/ready/invoke; VM subcommands сохраняют прежнюю семантику | Полный failure matrix и rollback; отсутствие частично готовой «healthy» VM; повторный `run` определён. CLI help и EN/RU user docs/tests синхронно меняются. Проверка совместимости с текущими именами и flags перед merge. |
| P2-04 / M | Luna readiness owner; `src/ssh.rs`, readiness tests | Readiness handshake: backend running, SSH auth, toolchain/agent version, session supervisor доступен | Никаких фиксированных пауз как доказательства готовности. Reverse SSH forwarding readiness проверяет фактический tunnel и нужные права. `ssh -O`/client StreamLocal настройки не доказывают `sshd` remote settings. Отдельные таймауты и диагностика каждого слоя. |
| P2-05 / M | Luna shell UX owner; `src/commands/exec.rs` (если отдельный) или отдельный session модуль | `run --shell` или эквивалент запускает интерактивную shell с PTY | Явный shell mode не смешивается с argv exec; stdin/stdout/resize/exit code корректны; attach после disconnect описан без ложного resume. CLI proposal повторно валидируется. |
| P2-06 / M | Luna docs owner, отдельные docs files | Quickstart functional alpha, ограничения доверия, поддерживаемая матрица host/backend/guest | EN/RU help/docs согласованы. Прямо сказано: alpha не изолирует от malicious guest root, network policy не обещана, host Docker socket не включается по умолчанию. |

### Phase 3 — долговечные интерактивные agent sessions

**Выход:** терминал клиента отделён от жизни agent process и VM, без превращения session supervisor в универсальный daemon.

| ID / размер | Владелец / файлы-кандидаты | Результат | Приёмка |
|---|---|---|---|
| P3-01 / L | Luna session owner; guest supervisor source/template, host session commands | Ограниченный guest-side supervisor управляет процессами сессий независимо от host SSH/CLI pid | PTY, stdin, resize, stdout/stderr, exit code; уникальный session ID; лимит сессий, CPU/RAM/disk, TTL. При выходе процесса attach сообщает exit status, не восстанавливает завершённый процесс. Перезапуск клиента/SSH не равен перезапуску VM или session child; все три жизненных цикла различаются. |
| P3-02 / M | Luna state owner, отдельный файл от P3-01 | Host state фиксирует VM/session ID, pid/protocol version, heartbeat и terminal state | Reboot/disconnect/reconnect различаются. Потерянная сессия отмечается unknown/error и reconciles; PID reuse не убивает чужой процесс. Atomic persistence и per-VM locks из P1. |
| P3-03 / M | Luna protocol owner | Версионированный локальный/SSH протокол управления сессией | Потоки ограничены по памяти/буферизации; клиент отключается без потери гостевого процесса при detached mode; foreground cancellation policy явна. Позже возможны JSON events и cancel IDs, не обязательны для начального supervisor. |
| P3-04 / S | Luna reviewer (read-only) | Проверка гонок, restart semantics, PTY и bounded resource behavior | Fake adapter проверяет детерминированность; отдельный disposable guest доказывает PTY/отключение/повторное подключение. |

### Phase 4 — приватные workspace, diff и apply

**Выход:** агент работает в отдельной копии проекта; изменения возвращаются обзорно и применяются под защитой от потери пользовательской работы.

| ID / размер | Владелец / файлы-кандидаты | Результат | Приёмка |
|---|---|---|---|
| P4-01 / L | Luna workspace owner; новый модуль `src/workspace/clone.rs` | Один task получает приватный clone в guest storage с фиксированным исходным commit/tree | Явно перечислить staged, unstaged, untracked и ignored inclusion; секретоподобные ignored файлы исключены по умолчанию. Безопасный начальный вариант — отказ с перечнем dirty states либо snapshot с явным включением. Зафиксировать snapshot hash и повторно проверить source tree до завершения capture, чтобы не собрать несогласованные версии. Host hooks не исполнять; submodules и LFS закрыты по умолчанию до отдельной политики. Никакой тихой потери файлов. |
| P4-02 / M | Luna workspace owner (выделить другой файл); diff exporter | `workspace diff` экспортирует patch/manifest без прямого изменения host checkout | Проверить бинарные файлы, rename/delete, file mode, большие файлы, symlink, submodule. Path traversal и symlink escape закрыты на обеих сторонах; diff размер/количество файлов ограничены. |
| P4-03 / L | Luna apply owner; новый `src/workspace/apply.rs` | `workspace apply` делает preflight и применяет patch только при совпадении базового host tree либо даёт reviewable conflict | Host edits после clone выявляются; при любом конфликте — ноль host writes. Проверить весь набор путей перед первым изменением, затем безопасное применение с rollback/atomic replace где возможно. Сохранять права и окончания строк по контракту. Dry-run/preview до write. |
| P4-04 / M | Luna mount owner; `src/mounts.rs` и tests только если отдельная передача | Явный альтернативный RW mount; существующий sanitized read-only workflow сохранён | RW mount opt-in отдельно от private clone; предупреждения и политика доверия. Backend capability preflight. Не расширять существующий sanitized mount в RW без нового флага и миграции docs. |
| P4-05 / M | Luna docs owner | EN/RU описания branch/dirty state, diff/apply и конфликтов | Примеры воспроизводимы; тесты на грязный checkout, symlink, конфликт и успешное применение. |

### Phase 5 — private Docker engine и публикация портов

**Выход:** доверенный workflow контейнерной разработки без неоднозначного доступа к Docker daemon и с управляемым host-to-guest TCP доступом.

| ID / размер | Владелец / файлы-кандидаты | Результат | Приёмка |
|---|---|---|---|
| P5-01 / M | Luna runtime owner; guest template/manifest, agent profile docs | Private Docker Engine внутри Linux guest; сначала выбрать rootless или обычный daemon с evidence | Решение учитывает buildkit, networking, storage, permissions и совместимость. Если daemon требует гостевой root, это остаётся внутри VM; не выдавать как дополнительную изоляцию от guest root. Не использовать host socket. `/var/lib/docker` требует подходящего guest block filesystem; host share не считать эквивалентом ext4 block storage. |
| P5-02 / M | Luna image owner, отдельные файлы от P5-01 | Pin Docker/toolchain versions и durable guest data volume | Upgrade/rollback, disk quota, cleanup и migration описаны; образы по digest, license/provenance записаны. Docker readiness проверяется daemon API из гостя. |
| P5-03 / L | Luna ports owner; новый `src/commands/port.rs`, state schema proposal | `port publish` определяет направление host → guest для dev server и TCP, host loopback bind по умолчанию | Отдельно отличать host → guest port publish от guest → host доступов (включая отдельный privileged Docker socket forwarding); не объединять в один неясный «port». Collision, IPv4/IPv6, restart/reconnect, stop/remove cleanup, stale mapping и durable state покрыты. Нельзя случайно bind `0.0.0.0`; внешняя публикация требует отдельного явного contract и теста. |
| P5-04 / M | Luna port transport owner, files isolated от P5-03 | Выбрать backend-native forward/gateway и обеспечить реальный readiness | Положительный тест с сервисом, слушающим `0.0.0.0` в guest; отрицательный для guest loopback и закрытого порта. Reconnect не удваивает listener. Backend без возможности — fail closed. |
| P5-05 / M | Luna docs owner | Развести private Docker и существующий `docker enable` host socket режим | Последний остаётся отдельным opt-in с явным root-equivalent предупреждением. Без изменений старой семантики. Не описывать его как default или как Docker Sandbox equivalent. |

### Phase 6 — обязательная сетевая политика и credential broker для safe beta

**Выход:** только если host enforcement Gate 0 доказан, egress и secrets имеют host-controlled policy. На этом gate alpha становится кандидатом на beta с ограниченным threat model.

| ID / размер | Владелец / файлы-кандидаты | Результат | Приёмка |
|---|---|---|---|
| P6-01 / L | Luna network owner; gateway/policy module, exact files после ADR | Default deny для guest egress и явный allowlist destination/protocol/port; host-managed gateway/firewall | Guest root не отключает enforcement. Тесты DNS UDP/TCP, IPv4/IPv6, literals, alternate resolver, redirects, QUIC/UDP, proxy bypass, private/link-local/metadata IP. Нет широкого host bridge. Policy apply атомарен и fail closed; backend/host capability checked до VM mutation. |
| P6-02 / L | Luna security owner; broker module + OS store adapter | Host credential broker выдаёт ограниченную per-sandbox identity через узкий proxy или API-aware flow | Не считать универсальный прозрачный HTTPS MITM рабочим решением. Поддерживать только явный whitelist API/provider/protocol flows; pinning, mTLS, custom trust store и не-HTTP несовместимые потоки fail closed для beta, пока отдельный адаптер не доказан. Guest не получает long-lived token. Точная destination/method/path policy, TLS validation, redirect revalidation, expiry/revocation и audit without secret. Scope API verbs, rate/budget/quota и per-sandbox revoke ограничивают злоупотребление разрешённым endpoint; даже успешная авторизация может тратить деньги или эксфильтровать разрешённые данные. Не обещать полную защиту. Credential store OS keychain — optional priority, абстрактный store тестируется отдельно. |
| P6-03 / M | Luna secrets owner; `src/secrets.rs`/`src/oauth.rs` только по отдельному scope | Существующие secret push и OAuth flows остаются явным direct mode; brokered mode добавляется отдельно | Direct mode явно обозначен как передача секрета в guest и исключён из safety гарантий beta. Refresh token остаётся host-side. Failure/wipe/revoke семантика и docs проверены. Нельзя менять значения legacy команд без migration. |
| P6-04 / M | Luna red-team test owner; `tests/security.rs` или новые изолированные tests | Негативные exfiltration и abuse tests против root guest и credential proxy | Попытки IPv6/DNS/IP literal, alternate route/resolver, redirect, TLS cert error и недопустимый endpoint блокируются host-side; допустимый endpoint работает в рамках verb/scope/rate/budget. Тест реально проходит через enforcement point, не только mock policy parser. Зафиксировать остаточный риск использования разрешённого доступа агентом. |
| P6-05 / M | Luna reviewer read-only | Threat model + enforcement evidence независимый review | Никаких маркетинговых слов «safe»/«sandboxed» без перечисления adversary и доказанных границ. Неустранённый обход закрывает beta gate. |

### Phase 7 — support admission, release и отдельные runtime исследования

**Выход:** поддерживаемые комбинации описаны на фактических проверках; release кандидат соответствует отдельному gate.

| ID / размер | Владелец / файлы-кандидаты | Результат | Приёмка |
|---|---|---|---|
| P7-01 / L | Luna platform owner; support matrix/docs | Отдельная матрица host × architecture × backend × guest × capability | Для MVP отдельно подтверждены macOS ARM64 + Tart + Linux ARM64. Linux host/backend combos admission только после live runs. Windows support вне MVP. Mocks и live tests размечены. |
| P7-02 / M | Luna release owner; release docs/notes | Сборка воспроизводимого чистого source revision и artifact evidence | `cargo test --locked`, `cargo fmt --all -- --check`, `cargo clippy --all-targets --locked -- -D warnings`, advisory gate; release build на target matrix. Зафиксировать exact commit/toolchain/artifact checksums и полные логи. E2E, пропущенный без opt-in, явно помечен как skipped, не как live. |
| P7-03 / M | Luna benchmark owner; отдельный report | OpenVMM/NVX как optional track: холодный старт, RSS, disk, workload benchmarks | Измерения на сопоставимой конфигурации и workload; не выводить RSS/performance из successful boot. OpenVMM продуктовая интеграция независимо gated. NVX — Linux/Windows optional исследование; macOS не заявлять. |
| P7-04 / M | Luna docs/release reviewer read-only | EN/RU docs, help, examples, threat model и actual support matrix согласованы | Existing RC остаётся RC; этот план не подразумевает commit, tag, push, publish или stable release. Генерируемый OpenWiki обновлять только документированным процессом после source changes, не вручную. |

## Зависимости между фазами

```mermaid
flowchart TD
  P0[Phase 0: contracts + Tart egress feasibility] --> P1[Phase 1: lifecycle correctness]
  P1 --> P2[Phase 2: guest + run + shell]
  P2 --> P3[Phase 3: durable sessions]
  P2 --> P4[Phase 4: private workspace]
  P2 --> P5[Phase 5: private Docker + ports]
  P0 --> P6[Phase 6: host policy + credential broker]
  P1 --> P6
  P2 --> P6
  P3 --> P7[Phase 7: admission + release]
  P4 --> P7
  P5 --> P7
  P6 --> P7
```

Сетевую policy feasibility исследовать рано, потому что она определяет архитектуру safe beta. Реализация broker/gateway может идти параллельно с Alpha только после ADR о target interface и при независимых файлах; безопасный beta не может быть выпущен до P6. Фазы 3–5 частично независимы после стабильного `run` contract.

## Milestone gates

| Milestone | Что можно утверждать | Что блокирует переход |
|---|---|---|
| Functional alpha | На конкретной проверенной матрице VM запускает OpenCode и shell, сессия работает, workspace приватен и экспортируется reviewable diff | Не обещать устойчивость против malicious guest root, отсутствие эксфильтрации или защиту секретов до P6. Успешный create/IP сам по себе не проходит alpha. |
| Safe beta | Host-side network enforcement доказан root-bypass tests; broker не отдаёт долгоживущие секреты; session/workspace/cleanup gates пройдены | Любой обход enforcement, host credential exposure, конфликт apply без обнаружения или неучтённый ресурс блокируют beta. Нужны supported matrix и независимый review. |
| Stable reproducible | Чистый source revision и pins воспроизводимо собираются/тестируются на заявленных платформах; release artifacts и границы поддержки зафиксированы | Нет стабильного статуса на основании RC, моков, единичного PoC или неподтверждённой платформы. |

## Валидация и доказательная планка

- **Unit/fake adapter:** deterministic state machine, capability preflight, error transitions, schema migration, argv encoding, lock ownership, cleanup. Это не доказывает поведение hypervisor или guest network.
- **SSH regression:** локальный настоящий SSH server или disposable guest для argv boundary, auth, PTY и StreamLocal permissions; не подменять SSH argv shim.
- **Live canonical path:** macOS ARM64/Tart/Linux ARM64: create, bootstrap, SSH key auth, run OpenCode, disconnect/attach, stop/restart/remove, workspace diff/apply и private Docker/port path по мере готовности. Каждый шаг указывать как live или mocked.
- **Negative security:** guest root пробует изменить firewall/route/DNS и обойти egress по IP/IPv6; проверяется на host enforcement point. Redirect/TLS/credential leak проверяются на broker. Без таких тестов safe beta не заявлять.
- **Race/crash:** одновременные run/start/stop/rm, процесс убит на каждом lifecycle boundary, повреждённая/старая metadata, lock stale, host reboot, диск заполнен. Сохранять полные логи отказа.
- **Workspace:** dirty/untracked/ignored checkout, symlink escape, traversal, concurrent host edit, patch conflict, disk quota; подтвердить отсутствие host write до явного apply.
- **Release gate:** в интеграционных checkpoint выполнить обязательный набор из P7-02: `cargo test --locked`, `cargo fmt --all -- --check`, `cargo clippy --all-targets --locked -- -D warnings`, dependency advisory check и target-specific release build. Не запускать широкие suites на каждом узком task без причины; полный suite поручать Luna-интегратору на согласованном gate. E2E skip явно записывать.

## Открытые вопросы, не блокирующие план

1. Предпочтительный clone формат: git worktree/clone или архивируемый snapshot с локальными и untracked файлами. Решить по P4-01; до решения dirty checkout должен приводить к безопасному отказу.
2. Rootless vs обычный Docker Engine в guest. Решить измерением и threat model в P5-01.
3. Конкретный host network enforcement mechanism для Tart. Это единственный ранний архитектурный блокер safe beta; Phase 0 должна установить доказуемость или вынести отдельный gateway/backend prerequisite.
4. Поддерживать ли credential broker в первом safe beta и для каких провайдеров. Решение не меняет существующие прямые `secret push`/OAuth workflows.
5. Слово `run`, названия `attach/workspace/port` и модель повторного запуска должны пройти CLI contract review; данный документ не фиксирует их как публичный интерфейс.

## Процесс выполнения агентами

Основной агент является **только архитектором**: принимает границы, фиксирует contracts/ADRs, назначает пакет с проверяемым scope и принимает результат. Все фактические чтения файлов и инструментальные операции, редактирование, тесты, сборки, git validation и live validation выполняют исполнители gpt-6-luna. Архитектор не подменяет исполнителя и не объявляет результаты без приложенных доказательств.

- Перед каждой задачей исполнитель получает файлы-владельца, точные предусловия, критерии приёмки и команды проверки. Не делегировать без такого контракта.
- На один параллельный task — один owner файла/набора непересекающихся файлов. Для общих файлов (`src/cli.rs`, state schema, `src/ssh.rs`) выдавать последовательные задачи либо отдельные участки с явной передачей.
- До редактирования исполнитель фиксирует `git status` и исходный diff по своим файлам; существующие изменения сохраняет. Не откатывает и не форматирует сторонние файлы.
- Независимый read-only reviewer — отдельный Luna после завершения исполнителя. Исправление review finding получает новый узкий task; reviewer не редактирует исходную работу.
- Для работы допускается до 2–3 параллельных исполнителей на непересекающихся путях, затем отдельный reviewer; на общем integration gate отдельный Luna-интегратор выполняет полный suite. Учитывать лимит команды: root + максимум 3 дочерних агента одновременно.
- Исполнитель возвращает diff summary, изменённые файлы, точные команды, exit code, полный лог ошибок и разделение mock/live. Если gate не пройден, сообщает blocker и evidence, не маскирует его заявлением о завершённой фазе.
- Любое изменение публичного CLI требует help + English/Russian docs + parsing/behavior tests; любое изменение source требует документированного OpenWiki maintenance workflow после source changes, но generated pages нельзя редактировать вручную.

## Шаблон задания исполнителю Luna

```text
Роль: исполнитель gpt-6-luna; task ID: <ID>.
Цель: <один измеримый результат>.
Предусловия: <принятый ADR/контракт, требуемая предыдущая фаза, ветка/worktree>.
Разрешённые файлы: <точный список; один владелец на каждый общий файл>.
Запрещённый scope: <соседние команды, metadata, docs, generated files и т. п.>.
Поведение/контракт: <входы, выходы, ошибки, backward compatibility>.
Положительная приёмка: <конкретные сценарии и доказательства>.
Отрицательная приёмка: <ошибки, обходы, races, failure cleanup>.
Проверки: <узкие команды; live или mock; не запускать иное без причины>.
Сохранение дерева: сначала git status и исходный diff; чужие изменения не трогать.
Результат: diff summary, файлы, команды, exit codes, полный failure output,
           live/mock distinction, unresolved blockers. Без commit/push/publish.
При неопределённости: остановить только зависимую часть, перечислить варианты
и evidence; независимую часть завершить. Не придумывать CLI/API контракт.
```

## Что этот план не утверждает

Он не утверждает, что vmcrate уже реализовал agent sessions, clone/diff/apply, private Docker daemon, `port publish`, host-enforced egress, credential broker или Docker/OpenShell compatibility. Он не превращает OpenVMM PoC/NVX в product backend, не объявляет Linux/Windows host support, не меняет команду `start`, не подразумевает установку runtime/загрузку зависимостей и не санкционирует commit, tag, push или публикацию релиза.
