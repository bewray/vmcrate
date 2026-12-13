# vmcrate orchestrator and on-demand sandboxes

> **Current runtime status (2026-12-12):** OpenVMM has been removed from
> vmcrate. MicroVM runtime is maintained in the separate `vmicro` repository
> and consumed as a pinned binary. Full-VM tracks are Tart (macOS), vetu
> (Linux), and Hyper-V (Windows). OpenVMM references below are historical
> design context, not current implementation or support claims.

## Краткое резюме

`vmcrate` уже умеет выбирать backend, проверять часть его возможностей и управлять жизненным циклом VM, но пока не предлагает каталог sandbox-профилей и единый механизм разрешения требований. Следующий шаг — добавить capability-aware каталог, команду `sandboxes` и `create --sandbox`, сохранив существующие `--backend`, `--os` и конфигурацию. Автоматический выбор должен быть детерминированным, проверяемым до изменений и никогда не переключаться на другой backend молча.

## Purpose and design direction

A sandbox is a requested execution environment, not a hypervisor name. Users should choose a named, versioned `SandboxProfile` describing guest and required behavior; vmcrate resolves it to a concrete host/backend/image tuple and then runs the same lifecycle primitives used by ordinary VMs. The first deliverable is selection and admission, not a claim that every backend has the same isolation or networking guarantees.

This proposal extends existing seams. `Backend` already owns discovery, image pull/clone, lifecycle, resources, status and run-argument assembly (`src/backends/mod.rs:101-193`). `api.rs` dispatches operations and holds admission helpers. Created VMs persist `BACKEND`, `BASE_IMAGE`, and `OS` in per-VM config (`src/commands/create.rs:157-170`). Keep those contracts working while introducing a stable resolved-plan object.

## Current state and concrete gaps

### What selection exists

- Global `backend`/`BACKEND` selects a process default. The default is Tart on macOS and Vetu on Linux (`src/backends/mod.rs:67-79`); config resolves `default_os` to macOS except for Vetu, where it is Linux (`src/config.rs:367-432`).
- `create --backend` overrides the configured backend and resets its implicit OS default before `--os` is applied (`src/cli.rs:36-51`, `src/commands/create.rs:30-40`). `create --os` and `--image` select guest OS and image independently; absent image, `Config::image_for` chooses the per-OS value (`src/commands/create.rs:76-96`, `src/config.rs:188-194`).
- Compose has per-service `backend`, `os`, and `image` fields (`src/compose.rs:22-44, 99-114`). Its `up` preflight validates the selected plan before pull/clone/start, checks host, installed backend, guest OS, mounts, Rosetta and local image ownership (`src/commands/compose.rs:285-370`). It can start a dependency level concurrently (`src/commands/compose.rs:422-447`). `links` validation constrains managed peer networking.
- Host support is checked in `api::backend_host_supported_for_kind`; guest/backend support is checked in `guest_supported`; GUI, host mounts and Rosetta are checked in `validate_features`; managed peer networking has separate backend-specific guards (`src/api.rs:76-106, 281-403`). Create runs host and guest checks before pull/clone and feature checks before clone (`src/commands/create.rs:76-129`).
- Existing state binds a VM to a backend. Lifecycle dispatch reads `BACKEND` and uses the configured default only for legacy metadata without that key (`src/api.rs:23-52`). Cross-backend cloning of a local VM image is rejected (`src/commands/create.rs:99-106`).

### Gaps for an orchestrator

There is no `SandboxProfile`, capability registry, unified `ResolvedSandbox` or `sandboxes` command. Capability policy is distributed across API helpers and command-specific validations; backend support and binary availability are separate checks, and capability methods are not represented as data. There is no general image/backend compatibility probe: an image-family mismatch warns and continues (`src/commands/create.rs:84-96`), while local VM image ownership is checked. There is also no explicit per-profile image default; `[image].macos`, `[image].linux`, `IMAGE_MACOS`, `IMAGE_LINUX`, and legacy `DEFAULT_IMAGE` are global config keys (`src/config.rs:44-48, 78-82, 188-194, 416-432`).

Backend is the unit persisted in VM state, but the selected profile and its revision/capability assumptions are not. No common placement planner chooses among multiple eligible backends. `available_backends` checks host support and backend executable presence, not a full set of guest, image, resource, network, or capability requirements (`src/api.rs:60-74`). OpenVMM has a trait implementation but its backend selection fails closed as reserved (`src/backends/mod.rs:84-98`).

## Concepts and boundaries

- **`SandboxProfile`**: user-facing, versioned requirements and defaults. Examples: `dev-linux`, `macos-gui`, `agent-safe-beta`. It declares guest family, image reference/pinning policy, required and preferred capabilities, resource floors, mount policy, network policy, and optional readiness contract. A profile is policy and intent; it does not implement a hypervisor.
- **`BackendKind`**: concrete adapter/runtime (`tart`, `vetu`, eventually others). It performs VM operations and reports host/guest constraints and capabilities. It remains persisted in VM metadata for routing existing VMs.
- **`GuestOs`**: guest operating-system family (`macos`, `linux`; Windows is parsed but rejected today: `src/platform.rs:11-36, 152-162`). Guest OS is independent of backend and profile name.
- **Capabilities**: typed, queryable facts such as `gui`, `rosetta`, `host_mounts`, `docker_forwarding`, `managed_peer_network`, `nested_virtualization`, and `snapshots`. Separate **supported**, **available on this host/configuration**, and **verified** status; do not encode unknown as false or true. Requirements are checked against available support, while the catalog reports evidence level.
- **Host constraints**: OS, architecture, hypervisor/kernel facilities and required tools/permissions. A backend may support a host family in code while actual prerequisites are missing. Report both adapter admission and prerequisite probe status.
- **Explicit selection** pins user intent and must either work or fail with a reason. **Auto selection** may rank only eligible candidates and must show the selected tuple and rationale. It never silently changes a previously explicit backend/profile, nor silently falls back after create/start failure.

A resolved plan should be immutable for one operation: `{profile_id, profile_revision, backend, guest_os, image, capabilities, resource_plan, network_policy}`. Store the actual backend, guest OS and image as today; add profile provenance as optional metadata so older state remains readable. Backend-specific commands remain behind `Backend`; profile policy and resolution belong in a separate catalog/resolver layer, not in Tart/Vetu adapters.

## Capability matrix (current evidence)

“Supported” below means the adapter/API claims or implements the behavior; “unverified” means no sufficient live proof is present. The code and wiki explicitly distinguish mocked coverage from live hypervisor behavior (`wiki/README.md` evidence policy; `wiki/testing.md`).

| Capability | Tart / macOS host | Tart / Linux host | Vetu / Linux host | OpenVMM (reserved/disabled) |
|---|---|---|---|---|
| GUI | Supported by Tart adapter (`src/backends/tart.rs:307-320`); actual display depends on host/runtime | Adapter can assemble GUI mode, but live support unverified | Unsupported; headless (`src/api.rs:296-300`; `src/backends/vetu.rs:11-16`) | Unsupported by API policy; prototype (`src/backends/openvmm.rs:5-12`) |
| Rosetta | Supported for Linux guest on Apple Silicon; not a macOS guest capability (`src/platform.rs:57-60`, Tart run args) | Unverified; do not infer from generic Tart admission | Unsupported (`src/api.rs:308-312`) | Unsupported (`src/api.rs:308-312`) |
| Host mounts | Adapter assembles Tart shared-directory args; available subject to mount security and host/runtime | Adapter path exists, but live behavior unverified | Unsupported (`src/api.rs:302-306`; Vetu docs) | Unsupported (`src/api.rs:302-306`) |
| Docker forwarding | Opt-in SSH socket forwarding exists as a vmcrate command; host daemon authority is privileged (`src/commands/docker.rs`; `docs/sandbox/threat-model.md:37,47`) | Same code path, live transport unverified | SSH-forwarding implementation exists, but backend/guest compatibility is not established as a profile capability | Unverified/disabled; no claim |
| Managed peer networking | Supported by vmcrate links on Tart shared guest network; two-guest live evidence is still called for (`src/api.rs:331-355`; `wiki/networking.md`) | Code admits Tart, but shared-network behavior unverified | Unsupported on default host-local network (`src/api.rs:331-369`) | Unsupported on default host-local network (`src/api.rs:331-369`) |
| Nested virtualization | Unknown; ordinary sibling Tart networking does not require it (`wiki/networking.md`) | Unknown | Unknown; not established by adapter contract | Unknown |
| Snapshots | No snapshot operation in current `Backend` trait (`src/backends/mod.rs:101-193`); unsupported as a vmcrate capability | Same | Same | Same |
| Default image config keys | `IMAGE_MACOS`/`[image].macos` and `DEFAULT_IMAGE` legacy alias; `IMAGE_LINUX` for Linux (`src/config.rs:44-48, 303-308, 416-432`) | Same keys; no Tart/Linux image compatibility proof | `IMAGE_LINUX`; OS default Linux. Image must be compatible with host architecture and Vetu (`src/config.rs:424-432`; `wiki/getting-started.md:35`) | Same generic image keys are present, but backend is reserved/disabled; no validated image default |

Do not turn this matrix into unconditional profile promises. Catalog entries should expose evidence such as `implemented`, `host-probed`, and `live-verified`, with verification platform/version and date where available.

## Selection and validation algorithm

### Precedence

Resolve each dimension independently, while preserving an explicitness marker:

1. Explicit `--sandbox PROFILE` or Compose `sandbox: PROFILE` supplies profile requirements/defaults.
2. Explicit `--backend` and/or `--os` override profile defaults only when compatible. A conflict is an error unless the profile explicitly permits overrides. The same applies to Compose `backend:`/`os:`.
3. Per-command explicit `--image` / Compose `image:` overrides the selected profile image, subject to compatibility validation.
4. Config `backend` and `default_os` supply legacy defaults when no profile/default dimension overrides them; global image keys supply image fallback.
5. `auto` selection is used only when neither profile/backend is explicit and the caller requests auto (or a future documented default). It enumerates eligible backends, ranks deterministically, and reports the decision. Keep today’s host-specific default behavior during migration; do not reinterpret existing config as auto.

If a profile names no backend and offers alternatives, it is a requirement set. For now, `--sandbox` can resolve to a single backend deterministically on the current host. Future multi-backend choice can add an explicit `--backend auto` without changing “explicit profile beats config default.”

### Validation order

Run all pure checks before any pull, clone, start or durable VM mutation. Error order is stable so scripts receive predictable diagnostics:

1. Parse profile/backend/guest selectors; reject unknown values and explicit contradictions.
2. Check host OS/architecture and backend runtime prerequisites (host support first, executable/permissions second).
3. Check guest OS support for the selected backend.
4. Check image/backend/guest compatibility. For named local VM images, check persisted backend and guest metadata. For registry images, use declared metadata or a backend probe; if compatibility cannot be established for a requirement, fail closed with “cannot verify” rather than silently continue.
5. Check all required capabilities and resource floors. Distinguish unsupported from supported-but-unavailable and unknown/unverified.
6. Validate mounts/paths/secrets policy, network mode, profile readiness, and operation-specific constraints.
7. Emit the resolved plan; only then enter the create transaction.

Suggested stable messages: `sandbox 'agent-safe-beta' requires managed egress, but backend 'vetu' does not provide it`; `backend 'vetu' requires a Linux host (detected: macOS/aarch64)`; `image 'X' has unknown guest OS; pass a verified image or choose a profile that permits unverified images`; `--sandbox 'macos-gui' conflicts with --os linux`. Include candidate alternatives only when they satisfy all hard requirements; never offer a misleading fallback.

### Compose expression

Add service-level `sandbox: PROFILE` alongside existing `backend`, `os`, and `image`. Resolve every selected service before any project mutation, just as current `up` preflight does (`src/commands/compose.rs:285-370`). Reject incompatible overrides during `compose config` as well as `up`. Links require a common managed-network capability and matching network policy; with no cross-backend network fabric, reject links across incompatible resolved backends before creating anything. Printed config includes resolved profile/backend/guest/image and capability evidence, but must continue treating interpolated values as public (existing warning in `wiki/compose.md`).

## Orchestrator responsibilities beyond placement

`vmcrate` is already more than a placement wrapper in selected paths: it has per-VM state, operation journals/locks, compose lifecycle, mount security, network policy and a host-side broker. Extend those controls consistently across every backend and profile.

- **Lifecycle and durable state:** maintain a VM identity independent of backend registry name; model requested, creating, ready, stopping, stopped, failed, deleting, and unknown states. Backend observation is authoritative for runtime state; metadata/journal are intent and provenance. Existing `doctor` is bounded observation, explicitly not reconciliation (`docs/sandbox/recovery-contract.md:1-34`).
- **Resource policy:** resolve profile min/default/max CPU, memory and disk against host capacity and backend limits. Reserve resources for concurrent starts; report actual applied values and backend inability to honor a request.
- **Mounts and secrets:** profiles declare none/read-only/private-copy/writable policy. Preserve existing path admission, sanitized copy, secret scanning and audit behavior. Keep long-lived provider credentials out of guests in brokered modes; direct secret/OAuth pushes and Docker forwarding are explicit authority grants, not “safe” profile capabilities (`docs/sandbox/threat-model.md:46-60`).
- **Egress and networking:** represent isolation mode and grants separately from backend choice. Guest firewalls cannot enforce policy against guest root; a safe profile needs host-enforced control on that backend/host. The Tart blackhole bypass proof is partial beta evidence; live broker grant/revocation remains open (`docs/sandbox/beta-network-gate.md:1-7,38-52`). Cross-backend networking needs a separately designed fabric; otherwise reject it.
- **Readiness:** profile defines what ready means (backend running, IP, SSH, guest agent/service health), deadlines and diagnostics. DHCP/IP is not equivalent to SSH or application readiness (`wiki/getting-started.md:48`; `src/commands/compose.rs:499-537`).
- **Idempotency:** use stable operation IDs and idempotency keys for create/start/delete; detect pre-existing matching ownership and configuration. Never treat a same-name unrelated VM as reusable. Current create rejects duplicates and Compose skips existing same-backend VMs but does not prove full profile identity.
- **Concurrency and locking:** acquire locks by VM identity and shared resources; retain Compose dependency-level parallel starts only after admission/reservation. Existing operation/store lock mechanisms are building blocks, not proof all paths are serialized (`src/operation_lock.rs`, `src/store_lock.rs`, `docs/sandbox/operation-locks.md`).
- **Cleanup and leases:** track ownership of VM, network attachments, forwards, temporary credentials and private workspace; cleanup only resources with confirmed ownership. Add lease expiry/reaper later, with dry-run and preservation of unknown resources. Do not infer deletion from a missing registry entry.
- **Observability and events:** emit structured lifecycle events with operation ID, profile revision, backend, phase, duration, retry number and safe error class. Redact credentials, raw environment values and sensitive backend output. Keep audit trail separate from debug logs.
- **Failure and retry:** classify retryable backend transport/timeouts separately from permanent admission/image/policy failures. Retry only idempotent operations with bounded deadlines/backoff. If outcome is uncertain, query and reconcile before retry; do not convert query error to “stopped” or delete an unknown VM. Existing backend helpers already bound queries and mutations (`src/backends/mod.rs:195-204`) and `doctor` preserves unknown/error distinctions.

## CLI and API proposal

### CLI

- `vmcrate sandboxes [--json]`: list built-in and configured profiles with guest, defaults, required/preferred capabilities, eligible backends on this host, image source, and evidence status. Human output is concise; JSON is schema-versioned and stable.
- `vmcrate create NAME --sandbox PROFILE`: resolve a profile, then run existing create path. Preserve `--backend`, `--os`, `--image`, resources and mounts. Report conflict errors before external commands.
- Compose service: `sandbox: PROFILE`; continue accepting `backend:` during migration. Add resolved plan output to `compose config` and use the same resolver in `pull` and `up`.
- `vmcrate info NAME` should display stored profile ID/revision when available alongside actual backend/OS/image. Existing VM commands remain usable without profile metadata.

### Machine-readable contracts

Version initial JSON independently of CLI release. Example list envelope:

```json
{
  "schema_version": 1,
  "host": {"os": "macos", "arch": "aarch64"},
  "sandboxes": [{
    "id": "dev-linux",
    "revision": 1,
    "guest_os": "linux",
    "image_key": "image.linux",
    "required_capabilities": ["host_mounts"],
    "preferred_capabilities": ["rosetta"],
    "backends": [{"kind": "tart", "eligible": true,
      "capabilities": {"host_mounts": {"status": "implemented", "evidence": "adapter"}}}]
  }]
}
```

Profile definition schema (built-ins first; external user profiles can be a later slice): `schema_version`, `id`, `revision`, `guest_os`, optional `backend` or allowed backend list, `image`/`image_key`, required/preferred capabilities, resource constraints, mount/network policy, readiness contract, and an explicit `allow_unverified` policy. Reject unknown required capability names; preserve unknown optional metadata for forward compatibility only if it cannot relax security.

Resolution output should include `schema_version`, `requested`, `resolved`, `overrides`, `capabilities`, `validation`, and `warnings`. Do not include secrets or interpolated values that may contain secrets. Errors should be structured internally (`code`, `field`, `message`, `candidates`) while retaining readable CLI text.

### Deprecations and compatibility

No immediate deprecation of `--backend`, `--os`, global `backend`, or Compose `backend:`. They keep their present meanings without `--sandbox`. Document `--sandbox` as the preferred intent-oriented interface. After profiles have broad coverage, consider deprecating only ambiguous defaults with a warning period. Preserve legacy aliases (`microvm` currently parses to Vetu) and legacy metadata fallback; do not rewrite old state files as part of read-only selection. Never migrate a VM to another backend implicitly.

## Phased implementation plan

Each slice is independently reviewable. Tests below are acceptance work for the implementing slice, not evidence already achieved.

### Slice 1 — capability-aware catalog and create resolution

**Scope:** add typed capability descriptors and a built-in profile catalog; expose `vmcrate sandboxes [--json]`; add `create --sandbox`; resolve selector precedence, report conflicts, validate host/backend/guest/capabilities/image ownership before pull/clone, and persist optional profile ID/revision while continuing to persist `BACKEND`, `OS`, and `BASE_IMAGE`.

**Likely files:** new `src/sandbox_profile.rs` (catalog, profile schema and resolver); `src/lib.rs` module export; `src/cli.rs` command/flag; new `src/commands/sandboxes.rs`; `src/commands/mod.rs`; `src/commands/create.rs`; `src/config.rs` only if adding profile config; `src/api.rs` capability/host inspection; `src/compose.rs` and `src/commands/compose.rs` only for shared resolver types later if scope allows. Update CLI/profile docs in a later documentation-only pass; this requested architecture document is not a user-facing command reference.

**Tests:** catalog serialization/schema and stable ordering; each built-in entry's capability evidence; precedence table (sandbox, backend/OS, config); contradictory explicit selectors fail; host/guest/capability/image admission happens before fake backend pull/clone; no silent fallback; legacy no-profile create and state parsing unchanged; JSON output has schema version and excludes secrets.

**Acceptance:** `sandboxes` accurately labels OpenVMM disabled and unverified claims; create resolves a named profile and prints deterministic tuple; an invalid or conflicting request performs zero VM mutations; legacy invocations behave as before; stored profile metadata is optional and old state remains readable.

### Slice 2 — Compose profile resolution

**Scope:** accept `sandbox:` per service, share the same resolver as create, validate entire selected plan before side effects, show resolved plans in `compose config`, and reject links incompatible with managed network capability.

**Likely files:** `src/compose.rs`, `src/commands/compose.rs`, resolver module, CLI integration tests.

**Tests:** profile plus explicit backend/OS conflicts; validation-before-pull across all services; links admitted/rejected by resolved capability; existing compose files without `sandbox:` unchanged; interpolated secret-like data not echoed in resolution diagnostics.

**Acceptance:** `config`, `pull`, and `up` agree on one plan; a failed admission creates/pulls nothing; current `backend:` plans remain valid.

### Slice 3 — State provenance, readiness and idempotent lifecycle

**Scope:** introduce versioned optional profile provenance and explicit operation state while keeping current flat config readable; define profile readiness; strengthen ownership checks and reconciliation around uncertain mutations.

**Likely files:** `src/state.rs`, `src/operation_journal.rs`, `src/operation_lock.rs`, `src/commands/create.rs`, `src/commands/start.rs`, `src/commands/lifecycle.rs`, `src/commands/doctor.rs` or its module, `src/api.rs`.

**Tests:** old/new metadata round trips; interrupted create/start observations; duplicate-name ownership; readiness deadline classifications; query timeout stays unknown; retry does not duplicate VM or drop unknown resources.

**Acceptance:** existing VMs without profile metadata remain manageable; operation outcomes are inspectable; no automatic repair deletes an unowned/unknown VM.

### Slice 4 — Resource reservations and network policy integration

**Scope:** enforce per-profile resource floors/limits with host admission; bind managed egress/network policy identity to sandbox ownership; provide explicit cross-backend network capability only after a separately verified design.

**Likely files:** new resource planner module, `src/network_policy.rs`, `src/sandbox_broker.rs`, `src/isolated_network.rs`, backend adapters, `src/commands/run.rs`, `src/commands/compose.rs`.

**Tests:** concurrent reservation accounting; policy default-deny and revocation across supported transport; host/guest-root bypass probes for every claimed safe backend; grant revocation closes active sessions; backend mismatch fails before VM mutation.

**Acceptance:** safe-network profile is advertised only on host/backend tuples with current live evidence and passed security review; unsupported network combinations fail closed.

### Slice 5 — Leases, cleanup and operations API

**Scope:** owned-resource inventory and leases for VM, forwards, network attachments and temporary workspace; structured event stream and stable operation/result API; bounded retries and cleanup.

**Likely files:** `src/state.rs`, `src/commands/events.rs`, `src/logging.rs`, `src/operation_journal.rs`, `src/commands/lifecycle.rs`, backend trait extensions.

**Tests:** lease expiry with dry-run; cleanup preserves unknown resources; event redaction; retries only for idempotent classifications; crash/restart recovery matrix.

**Acceptance:** an interrupted operation can be diagnosed and safely resumed or explicitly cleaned; all released resources have ownership evidence and audit events.

## Risks and open questions

1. **Mixed backends:** Compose currently models a per-service backend, but adapters are host-specific and links depend on Tart shared networking. Is a single project allowed to span host-local networks if no links exist? What network fabric, if any, should connect backends?
2. **Guest/image compatibility:** OCI/local names do not reliably reveal guest OS, architecture, boot mode, agent/SSH readiness, or required drivers. Should profiles require digest-pinned image metadata and a signed compatibility manifest, or can backend probes establish sufficient facts?
3. **Networking semantics:** the current managed peer mechanism writes guest hosts entries and assumes mutual reachability. Host-mediated egress broker evidence is partial. Which profile is allowed to claim “safe” and under which exact host/backend/runtime versions?
4. **Capability drift:** runtime versions and host permissions can change after profile listing. Re-probe at create/start boundaries, store observed versions, and decide when drift blocks restart versus emits a warning.
5. **Security boundary:** VM isolation is not a claim against host/kernel/hypervisor compromise. Writable mounts, direct secrets, ambient SSH settings, and Docker socket access expand authority. Profiles must express these tradeoffs rather than implying one blanket “sandboxed” level (`docs/sandbox/threat-model.md:40-73`).
6. **Performance and capacity:** profile resolution is cheap, but image pulls, cloning and concurrent starts consume disk, memory and registry bandwidth. Resource reservations, cache ownership and eviction need policy before auto-placement across multiple backends.
7. **Profile ownership and extensibility:** should custom profiles be TOML/YAML files, embedded built-ins only, or eventually remotely distributed? Define trust/signature and precedence before accepting profile content that can request mounts, secrets or network authority.
8. **Snapshots and rollback:** no backend trait support currently exists. Decide whether snapshot is a capability distinct from clone, and how secret/mount/network state is excluded or restored.

## Source basis

This proposal was audited against the current backend/API/CLI/create/lifecycle/Compose/config/platform code; `docs/sandbox/architecture-baseline.md`, `threat-model.md`, `run-contract.md`, `beta-network-gate.md`, and `recovery-contract.md`; and the current `wiki/*.md`. Source citations above identify behavior and contract boundaries. Mocks and adapter command construction are not treated as live backend verification.
