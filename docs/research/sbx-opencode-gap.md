# Docker Sandboxes and OpenCode: vmcrate gap analysis

## Краткое резюме

Docker `sbx` соединяет запуск coding-agent, готовые workload kits и локальные/облачные microVM в одном CLI. OpenCode задаёт более богатую модель конфигурации агента, прав и сессий, но сам по себе не является sandbox. `vmcrate` уже реализует agent `run`, приватную рабочую копию, host-side broker и управление сессией; главный разрыв — узкий закреплённый профиль, неполная live-проверка безопасности и отсутствие общей экосистемы kits/образов и облачного исполнения. Рекомендуется развивать совместимый UX и воспроизводимую упаковку, не копируя неподтверждённые обещания безопасности `sbx`.

## Scope and evidence

Product facts below come only from the locally supplied source texts. “Unverified” means those sources do not establish the behavior or this repository contains no live evidence. vmcrate implementation references describe code and documented status, not independent runtime verification. Product sources: [Docker Sandboxes](https://www.docker.com/products/docker-sandboxes/), [Docker Sandboxes docs](https://docs.docker.com/ai/sandboxes/), [base images](https://docs.docker.com/ai/sandboxes/customize/author/base-images/), [OpenCode intro](https://opencode.ai/docs/), [OpenCode agents](https://opencode.ai/docs/agents/).

## What the products are

### Docker `sbx`

Docker describes Sandboxes as disposable isolated environments for coding agents, backed by microVMs with a separate kernel and a private Docker Engine per sandbox. The CLI starts an agent with `sbx run <agent>`; the marketing source explicitly shows Claude Code and Codex, while docs list Claude Code, Codex, Copilot, Cursor, Devin, Docker Agent, Droid, Kiro, OpenCode, Shell, and other workflows. The marketing FAQ additionally names Gemini, Warp, and NanoClaw. Agent availability is therefore source-dependent; do not treat either list as a complete immutable catalog. [Docker overview](https://docs.docker.com/ai/sandboxes/)

Kits package workload image/entrypoint and configuration such as network policy, credentials, tools, and agent context. Docs distinguish an agent workload from tool mixins and composable kit sets. Built-in agent names resolve to Debian-based `docker.io/sbx/<NAME>:latest`; older Ubuntu templates are a separate catalog, and custom Linux images are supported subject to a non-root `agent` account and launch contract. The base-image page is marked Early Access. [Base images](https://docs.docker.com/ai/sandboxes/customize/author/base-images/)

The local and cloud modes use the `sbx` CLI, but the docs explicitly say they have separate credentials, network policies, and lifecycle controls. The marketing page claims the same microVM model in both and `sbx move` carries filesystem state between them; cloud compute is metered, model-provider charges are separate. Local sandboxes are presented as free. Lifecycle includes creation/launch, unattended operation and detach, management, and moving local/cloud. Exact retention, automatic expiry, deletion guarantees, and API semantics are not established by the supplied texts. [Docker overview](https://docs.docker.com/ai/sandboxes/), [Docker Sandboxes](https://www.docker.com/products/docker-sandboxes/)

### OpenCode model and sbx packaging

OpenCode is an open-source coding agent available as CLI, desktop, and web app; it connects directly to many model providers and supports configuration, plugins, MCP servers, and commands. Its agent definitions combine prompt, model preference, permissions, and display details. Agents can be primary, subagents, or both; subagents use child sessions. Configuration is global or project-scoped under `.opencode/agents`, with project discovery from the current directory toward filesystem root. [OpenCode intro](https://opencode.ai/docs/), [Agents](https://opencode.ai/docs/agents/)

Permissions are ordered allow/ask/deny rules over actions/resources; last matching rule wins. Hidden controls visibility, not access. OpenCode also has MCP/server configuration and persistent session concepts, but their precise operational guarantees are outside the supplied pages. A project-scoped `.opencode` directory is configuration exposed from the workspace; the sources do not claim it is separately isolated or safe to trust.

Docker packages OpenCode as a workload by selecting its template image, setting `USER agent`, and launching `opencode`. The supplied base-image page gives a v3 kit example declaring allowed domains, an Anthropic credential injection rule, and `AGENTS.md` context. The credential value remains on the host; the descriptor names service/key and injection behavior. This is packaging plus sandbox policy, not a replacement for OpenCode's agent permission model. [Base images](https://docs.docker.com/ai/sandboxes/customize/author/base-images/)

## Capability comparison

“OpenCode packaging” means OpenCode configured/packaged without claiming Docker sandbox guarantees.

| Capability | Docker `sbx` | OpenCode packaging | vmcrate current evidence |
|---|---|---|---|
| Isolation | Product claims microVM, own kernel and private Docker Engine; local/cloud same model is marketing claim | None implied by agent runtime or Docker image | VM backends Tart/Vetu; profile runtime currently pins macOS ARM64 + Tart + Linux ARM64. No general malicious-guest isolation claim; live validation gaps remain. |
| Agent launch UX | `sbx run <agent>`; detach and continue | CLI/TUI, desktop, web; configure/connect separately | `vmcrate run --agent codex|opencode ...`; attach/detach and reuse exist, but constrained profile and explicit arguments. |
| Base images/kits | Built-in agent images, template images, custom workloads, mixins and kit sets | Install OpenCode binary/container; no kit catalog in supplied OpenCode pages | One pinned profile manifest/artifact bundle; Codex primary and OpenCode secondary. No general image/workload catalog. |
| Network/egress | Kit allow rules; docs separate local/cloud policy; org governance adds controls | Agent permission rules cover web tools, not VM-level egress | Host-mediated policy and broker routes implemented in run path, but safe-beta/live enforcement remains unverified; direct egress policy profile constrained. |
| Secrets/credentials | Host-held secrets injected through configured proxy; per-sandbox MCP secrets | Provider configuration/auth supported; no custody guarantees stated by supplied pages | Secret scan/push and OAuth custody; OAuth refresh/client secret stay host-side but pushed access token enters guest. Broker provider credentials stored host-side. |
| Sessions/history | Long-running detached sandboxes implied; detailed session/history model unverified | Named agents and child sessions; session stores agent/model selection per source | Durable owned-run identity/phase plus live runtime session; attach only while agent is running; completed sessions are not resumed. |
| Local/cloud parity | Same microVM claim; separate credentials/policies/lifecycle; move recreates filesystem | Local CLI/desktop/web and provider connection; no cloud parity claim | Local host/backend only; cloud execution/move absent. |
| MCP/tooling | MCP catalog/gateway, enable per sandbox, secrets in sbx store | MCP servers, plugins, tools, skills; agent-specific permissions | No MCP catalog/gateway in run profile; bounded provider broker is model API-specific, not general tool protocol. |
| Observability | Docs navigation includes Audit Logs API; detail not in supplied source | Session/agent UX; observability specifics unverified | Journals and doctor observe command intent/status; broker/runtime status, local logs; not a full event/audit product. |
| Multi-agent/compose | Multiple agents supported; kits compose mixins; sbx Compose semantics unverified | Primary/subagent with child sessions and permissions | Compose orchestrates VM services; run supports one Codex/OpenCode process per owned run. No mapped OpenCode subagent governance. |
| Lifecycle/cleanup | Create/run/detach/manage/move; exact expiry/cleanup guarantees unverified | Agent sessions; sandbox lifecycle external | VM create/start/stop/rm contracts plus owned run state; reaper/lease and crash reconciliation incomplete. |

## vmcrate gap analysis

### Existing strengths

- **VM lifecycle and backend boundary:** backend trait covers discovery, image pull/clone, lifecycle, resources, status and run argument assembly; VM metadata records backend/image/OS. See `src/backends/mod.rs`, `src/backends/tart.rs`, `src/backends/vetu.rs`, `src/platform.rs`, `src/commands/create.rs`, `src/api.rs`.
- **Agent run is implemented:** `run` validates inputs, snapshots a private workspace, creates an owned pinned VM, transfers profile/workspace, bootstraps and probes readiness, starts broker/session, and supports attach/detach and identity-matched reuse. See `src/commands/run.rs`, `src/sandbox_session.rs`, `src/run_profile.rs`, `docs/sandbox/run-contract.md`.
- **Mount and workspace controls:** ordinary mounts have policy and sanitized-copy handling; agent workspace capture avoids mounting the checkout writable and records identity/fingerprint. See `src/mounts.rs`, `src/commands/create.rs`, `src/commands/run.rs`, `docs/sandbox/workspace-contract.md`.
- **Credential custody and egress architecture:** OAuth refresh credentials are host-side; provider broker configuration and host-mediated policy grants exist. `sandbox_broker` handles bounded protocol requests and provider forwarding. Direct guest secrets remain an explicit weaker path. See `src/oauth.rs`, `src/secrets.rs`, `src/sandbox_broker.rs`, `src/network_policy.rs`, `docs/sandbox/broker-contract.md`.
- **Sandbox profiles already exist in two different senses:** `src/sandboxes.rs` provides a capability-aware backend catalog for create selection; `src/run_profile.rs` validates a pinned agent runtime profile. The former is not an agent kit catalog, and the latter is intentionally narrow.
- **Lifecycle safety work:** operation journaling, locks, checked status and bounded stop/removal are implemented in part. Recovery documentation explicitly says this is not complete serialization/reconciliation. See `src/operation_journal.rs`, `src/operation_lock.rs`, `docs/sandbox/execution-status.md`, `docs/sandbox/recovery-contract.md`.

### Missing or weaker

1. **Ergonomics/discoverability:** no short `run <agent>` default resolving workspace/name/provider/profile, no uniform plan preview, and separate `sandboxes` vs agent-profile concepts can confuse users. Existing run is functional but requires careful explicit inputs (`src/commands/run.rs`, `docs/sandbox/cli-contract.md`).
2. **Kits and image catalog:** only a bundled, checksum-pinned profile supports a fixed platform/backend and two agents. No published/catalogued images, tool mixins, composable kit descriptors, or user-friendly workload authoring contract (`src/run_profile.rs`).
3. **Breadth of agent model:** OpenCode's configurable primary/subagent roles, ordered per-action permissions, MCP/plugin/tool configuration and project/global agent discovery are not represented in vmcrate's run contract. vmcrate launches OpenCode; it does not import/enforce its full config semantics (`src/commands/run.rs`, `src/run_profile.rs`).
4. **Session/history lifecycle:** durable identity/phase and live attach exist, but completed-session resume/history, session listing/export, and robust recovery after host/VM interruption are limited or absent (`src/commands/run.rs`; `docs/sandbox/execution-status.md`).
5. **Cloud parity:** no cloud backend, cloud credentials/control plane, transfer/move operation, or cross-environment lifecycle. This is a strategic gap versus Docker's claim, but substantial infrastructure scope (`src/backends/*`; `docs/architecture/orchestrator-and-sandboxes.md`).
6. **Security evidence:** host-mediated broker/egress code exists, but safe-beta depends on host-enforced egress bypass proof and live guest/broker validation. Documentation explicitly leaves these gates open (`docs/sandbox/beta-network-gate.md`, `docs/sandbox/tart-egress-feasibility.md`, `docs/sandbox/execution-status.md`).
7. **General tools/MCP and audit:** provider API broker is not an MCP gateway; there is no per-run tool-server catalog/credential lifecycle, and journals are not product audit logs. Compose is VM-oriented, not agent-session composition.

## Prioritized recommendations

These map onto the existing orchestrator slices (profile catalog/resolution, Compose, provenance/readiness, resources/network, leases/API) in `docs/architecture/orchestrator-and-sandboxes.md`, while respecting the agent-sandbox phases in `docs/sandbox/execution-status.md` and `docs/sandbox/run-contract.md`.

| Priority | Concrete slice and surface | Security tradeoff | Acceptance criteria |
|---|---|---|---|
| **P0** | Close the current supported run path's evidence and recovery gaps before widening policy: add a documented `vmcrate run <agent>`/`--plan` UX atop `src/commands/run.rs`, preserve explicit name/provider/workspace overrides, and complete the Phase 1 lifecycle lock/recovery work. Files: `src/cli.rs`, `src/commands/run.rs`, `src/operation_lock.rs`, `src/operation_journal.rs`, `docs/sandbox/execution-status.md`. | Fewer user decisions can hide defaults; print resolved profile/backend/image/network/trust mode and require explicit opt-in for direct credentials or host Docker authority. Do not label host-mediated mode safe until the egress gate passes. | Plan mode is side-effect free and redacted; omitted values resolve deterministically; conflicting reuse fails before mutation; interruption is observable and recovery never treats unknown as stopped; supported host/backend guest acceptance evidence is recorded. |
| **P0** | Finish safe-beta proof as a gate, not a feature claim: live host-enforced egress/bypass and broker grant/revoke tests on admitted Tart path; keep unsupported mode unavailable. Files: `src/network_policy.rs`, `src/sandbox_broker.rs`, `docs/sandbox/beta-network-gate.md`, `docs/sandbox/tart-egress-feasibility.md`, run profile policy. | Stronger host enforcement adds complexity and can still permit data abuse through allowed provider APIs; constrain operations, expiry, rate/budget and audit. | Guest root cannot bypass denied egress; grants are host-mediated, scoped, expiring and revocable; secrets never appear in guest, argv, logs or audit; independent security review and live test evidence pass before beta designation. |
| **P1** | Generalize packaging into versioned agent kits: agent/runtime artifact, pinned digest, entrypoint/readiness, tool mixins, workspace contract, network/credential requirements. Build on `src/run_profile.rs` and `src/sandboxes.rs`; expose `vmcrate kits list/show/validate` and `run --kit`. Align with architecture Slice 1 (catalog/create resolution) and Slice 3 (provenance/readiness). | Third-party kits are executable supply-chain inputs. Require pinned digests/checksums, provenance, schema validation, no embedded secrets, and explicit capability grants; never inherit permissions invisibly from a base image. | Two built-in agents and a custom kit resolve to deterministic plans; invalid/unknown required capabilities fail before VM side effects; kit provenance and revision persist; reproducible artifact verification succeeds. |
| **P1** | Add explicit OpenCode adapter/config contract: validate project/global `.opencode` exposure, agent ID/model selection, permissions, MCP endpoints, and launch/session arguments. Files: new agent adapter/config module, `src/commands/run.rs`, `src/sandbox_session.rs`; CLI `run --agent opencode --opencode-agent ID`. | Project configuration is untrusted input and can widen tools, permissions, providers or network use. Make effective policy visible; vmcrate host controls remain authoritative and deny unsupported MCP or egress paths. | Effective agent/model/tool policy is shown without secrets; project config cannot relax host-enforced controls; primary/subagent launch is either supported and tested or rejected clearly; sessions identify agent/model/config fingerprint. |
| **P1** | Formalize session list/inspect/export and interruption semantics before claiming persistent history. Files: `src/commands/run.rs`, `src/sandbox_session.rs`, `src/operation_journal.rs`, run record schema; CLI `runs`, `run inspect`, `run export`. Align architecture Slice 3 and lifecycle contracts. | Persisted transcripts and workspace state may contain source or credentials; export must be explicit, private, and redact broker material. | Detached live session reattaches; completed/interrupted states are distinguishable; restart/resume semantics are explicit; session metadata survives CLI exit and recovery; cleanup removes owned transient resources only after confirmed state. |
| **P2** | Add cloud backend and move only after a backend-neutral immutable run plan and transfer format exist. Files: `src/backends/mod.rs`, `src/commands/run.rs`, `src/sandboxes.rs`; future `run --cloud`, `move --to`. Align architecture Slices 1, 3, 5. | Cloud expands trust, billing, identity, data residency, and credential boundaries; local/cloud credential and policy separation should be explicit, as Docker docs themselves state. | Same pinned kit and workspace fingerprint run in both; transfer is integrity-checked and resumable; policy/identity differences are surfaced; no silent downgrade; delete/expiry behavior and cost controls are documented and tested. |
| **P2** | Add per-run MCP/tool catalog and Compose agent workflows only after broker identity/audit contracts are stable. Files: `src/sandbox_broker.rs`, `src/compose.rs`, new MCP registry; CLI `mcp` / Compose agent services. | MCP tools can hold broad authority; scope credentials/server availability per run and log decisions without secret payloads. | A server can be enabled for one run, denied to another, and revoked; credentials remain host-side; Compose preflights all services before side effects and rejects incompatible policy/network combinations. |

## What not to copy

- Do not copy “same isolation everywhere” as a guarantee until each backend/host tuple has live evidence. Keep unknown capability status distinct from supported.
- Do not copy default dangerous-permissions/YOLO launch as a substitute for host controls. Isolation and agent permission rules are separate layers.
- Do not copy arbitrary transparent HTTPS interception or broad token injection. Preserve provider-specific broker operations and explicitly scoped direct-secret trust modes.
- Do not equate OpenCode `allow/ask/deny` rules with VM egress, filesystem isolation, or protection from guest root. Agent configuration is not the host security boundary.
- Do not add Docker socket forwarding to a constrained agent profile. Existing `docker enable` grants access to the host daemon; keep a future private guest engine distinct.
- Do not add cloud move, autonomous cleanup, or session resume semantics based only on filesystem copy. Define ownership, integrity, idempotency, recovery, expiry, and conflict behavior first.

## Open questions

- Which host/backend/guest tuple is the supported first-class contract, and what live acceptance evidence is required before stable status?
- Should user kits be local-only initially, or fetched from registries? What signature/provenance policy and revocation model applies?
- How should OpenCode project config be merged with host policy, and which MCP transports are admissible through the broker?
- What does “resume” mean after agent exit: reattach only, restart same process, or continue conversation history? Which state is retained and for how long?
- Which cloud provider/control plane, tenancy, region, billing limits, data deletion, and identity integration are in scope for parity?
- Which lifecycle operations remain outside current cooperative locks, and what crash/reboot reconciliation can be proven without deleting unknown resources?

## Top five gaps

1. Live evidence and recovery for safe host-enforced egress/broker policy.
2. General, pinned agent kits and workload/image catalog beyond one constrained profile.
3. `run <agent>` defaults and transparent resolved-plan UX.
4. Full OpenCode agent/MCP configuration integration and explicit policy composition.
5. Cloud execution/move parity, including identity, policy, billing, and lifecycle contracts.
