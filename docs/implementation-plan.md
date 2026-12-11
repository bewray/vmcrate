# Implementation plan: microVM backends and host forwarding

This plan separates delivered changes from open work. Compose per-service backend selection and routing are implemented. Linux passes both Tart and Vetu adapter host checks, and the mixed plan has shim-based CI coverage; no real mixed-backend VM project was run. Explicit host Docker socket forwarding is implemented. A distinct microVM runtime was evaluated but is not integrated; private Docker Sandboxes integration, full backend parity, and live Linux/Tart and Linux/Vetu verification remain open. Status reflects the workspace on 2026-12-10, including the Tart live smoke recorded in `docs/platform-completion-report.md`.

## Current verified baseline

- The supported backend kinds are Tart and Vetu. OpenVMM is added as an additional backend: its name parses in `--backend` and `.conf` metadata, `select()` returns the adapter, but all hypervisor operations are fail-closed stubs — no real VM execution yet. AVF and QEMU are reserved and fail closed. `apple` aliases `avf`; the legacy spellings `microvm`, `micro-vm`, and `microsandbox` alias Vetu. A separate microVM SDK was evaluated but is not an implemented vmcrate backend. The word “qwen” is unresolved and is not treated as `qemu`.
- The default backend is Tart on macOS and vetu on Linux. `init --backend` now persists the selected canonical default (`tart` or `vetu`); `create --backend` selects and persists a backend per VM. Named lifecycle operations resolve the VM backend from its `.conf` metadata, with the configured default used for legacy metadata.
- Tart supports macOS and Linux guests. Vetu supports Linux guests. Vetu rejects GUI, host directory mounts, and Rosetta. The managed peer network workflow is currently Tart-only. The remaining backend-neutral commands reach guests through SSH/SCP and therefore require a compatible running VM and guest environment.
- `ps` combines Tart and Vetu registries. Compose services inherit the configured default or select `backend: tart|vetu` individually; managed `links` require Tart on both endpoints.
- Backend aliases are documented alongside their canonical names in CLI help and the support docs. No mapping from “qwen” to `qemu` is confirmed.
- Docker host socket access is an explicit privileged SSH-forwarding feature. It is not an `sbx` attachment or a private Docker daemon integration.
- The separate runtime maturity, compatibility and security assessment is in `docs/runtime-assessment.md`; it adds no product dependency or backend implementation.

## Backend and command capability matrix (current behavior)

`Yes` means the command's backend operation exists. It does not guarantee a real VM execution was run in this workspace. `Limited` means the command exists but a capability is rejected or unavailable for that backend. `Reserved` means selection fails closed before the operation.

| Command family | Tart | vetu | AVF / QEMU | Notes |
| --- | --- | --- | --- | --- |
| `init` | Yes | Yes | Reserved | Verifies the configured backend; generates the host SSH key. |
| `pull`, `create` | Yes | Yes | Reserved | Create must use a guest OS supported by the selected backend. |
| `start`, `restart`, `stop`, `rm`, `ps`, `logs`, `info`, `ip` | Yes | Yes | Reserved | VM lifecycle/probes dispatch through `api` to one configured backend. |
| `ssh`, `exec`, `keyinstall`, `cp`, `provision` | Yes | Yes | Reserved | Guest-side work uses SSH/SCP; guest image must provide the expected access. |
| `mount`, `sync` | Yes | Limited | Reserved | Vetu rejects host directory mounts; Tart supports them subject to mount policy. |
| `secret` | Yes | Yes | Reserved | Host-side storage is backend-independent; push/wipe require a reachable guest over SSH. |
| `oauth` | Yes | Yes | Reserved | Tokens are host-held; push/wipe require SSH into the guest. Review OAuth security independently. |
| `os list` | Yes | Yes | Reserved | Catalog reflects the selected backend's guest capability. |
| `net pair`, `compose net`, Compose `links` | Yes | Limited | Reserved | Managed guest-to-guest networking currently requires Tart's reachable sibling NAT network. |
| `build` / provisioning recipes | Yes | Yes | Reserved | Uses create/start/exec operations; compatibility follows guest and backend limits. |
| Compose services | Yes | Yes | Reserved | Each service can select a backend; links require both services on Tart. Images/build recipes and mounts are checked before mutations. |
| GUI display | Yes | No | Reserved | Vetu is headless-only. |
| Rosetta | Yes, Linux guest on supported Apple Silicon host | No | Reserved | Backend and guest/host architecture constraints apply. |

This matrix records the supported adapters and their known limits. Named VM operations route from the backend persisted in that VM's metadata; Compose routes each service from its `backend` field or the process default. Linux passes both Tart and Vetu host gates, but no real mixed-backend project was run. Mocked tests do not establish live host/hypervisor behavior. A limited macOS/Tart Ubuntu lifecycle smoke passed; Linux/Tart and Linux/Vetu live checks remain open.

## OpenVMM additional backend (added)

OpenVMM (Microsoft) is added as an additional backend for cross-platform microVM support:
- **Hosts:** Linux (KVM, x86_64/aarch64), Windows (WHP, x86_64/aarch64), macOS ARM64 (HVF)
- **Guests:** Linux only
- **Unimplemented CLI proposal:** `openvmm start|stop|delete|ip|list|pull|clone|set` is a placeholder, not a verified upstream contract; execution is blocked.
- **Capability policy:** headless-only, no host directory mounts, no Rosetta, no managed peer networking
- **Host-gate:** `backend_host_supported_for_kind(OpenVmm)` validates host OS + architecture before any mutation
- **Status:** fail-closed stub — `select()` returns the adapter, but all hypervisor operations return errors until a real OpenVMM binary and guest-agent contract are integrated
- **Config:** `openvmm_bin` in `Config`, overridable via `VMCRATE_OPENVMM_BIN` env or `OPENVMM_BIN` in `config.toml`

## Phases

### 1. Backend selection and naming

**Status: DONE for Tart/Vetu selection and Compose routing.** `init --backend` persists the default. `create --backend` stores canonical backend metadata on the VM, and named operations route from that metadata. Compose accepts a backend per service, plans and validates selected services before mutations, and dispatches image pulls, builds, and clones to that backend. Existing metadata without `BACKEND` falls back to the process default. Cross-backend local image clones and mixed-backend managed links are rejected before mutation.

Still open beyond this implementation:

- A distinct microVM runtime remains open; an SDK evaluation is not evidence of a delivered backend.
- “qwen” remains an unresolved term; do not normalize it to `qemu`. `apple` remains an alias for reserved AVF.

**Completed evidence:** CLI/help, config persistence, per-VM metadata, cross-backend clone rejection, fail-closed metadata resolution, and routing tests are documented in the backend report.

### 2. Make the backend/command matrix executable

**Status: DONE for current command dispatch and mocked coverage.** `Backend` is in `src/backends/mod.rs`; command dispatch is backend-neutral through `src/api.rs`. The backend report lists passing unit and CLI integration tests, including cross-review fixes. Real adapter runs remain open in phase 4.

The cross-review tests cover cross-backend source rejection and unreadable metadata. Keep live host checks separate from mocked coverage.

**Completed evidence:** the backend report records 140 unit tests and 84 CLI integration tests passing. The matrix was reviewed independently; the material dispatch gaps found were fixed and covered. Real host checks remain open.

### 3. Investigate Docker Desktop / Docker Sandboxes forwarding

**Status: Host Docker forwarding implemented; private Sandboxes engine integration remains open.** vmcrate has an explicit per-VM `docker enable/disable` opt-in that forwards the selected local Docker Unix socket through pinned SSH into a Linux guest. This is privileged host daemon access, documented as root-equivalent. It is not a private daemon, Sandboxes attachment, or `sbx port publish` integration. See `docs/docker-completion-report.md` for implementation and verification limits. Docker Sandboxes are a design reference only; vmcrate does not depend on `sbx` or claim Sandboxes isolation.

Primary references, checked 2026-12-10:

- [Docker Sandboxes: install and platform requirements](https://docs.docker.com/ai/sandboxes/install/) — standalone `sbx`, supported local host platforms and virtualization prerequisites.
- [Docker Sandboxes: isolation layers](https://docs.docker.com/ai/sandboxes/security/isolation/) — one microVM and private Docker engine per local sandbox, explicit workspace sharing and network boundaries.
- [Docker Sandboxes: develop and test locally](https://docs.docker.com/ai/sandboxes/workflows/development/) — `host.docker.internal` for host services; explicit `--publish` / `sbx port publish` to reach sandbox services from host; services must bind to `0.0.0.0` inside the sandbox.
- [Docker `sbx port publish` reference](https://docs.docker.com/reference/cli/sbx/port/publish/) — port mapping syntax and loopback defaults.
- [Docker retired features](https://docs.docker.com/retired/) — `docker sandbox` plugin removed in Docker Desktop 4.80.0; use standalone `sbx`.
- [Docker Desktop networking](https://docs.docker.com/desktop/features/networking/) — Docker Desktop VM networking and port publishing semantics for containers.
- [Docker Desktop host network driver](https://docs.docker.com/engine/network/drivers/host/) — opt-in, layer 4 host networking on Docker Desktop 4.34+, unavailable with Enhanced Container Isolation.
- [Tart project documentation](https://github.com/openai/tart/blob/main/docs/faq.md) — guest-to-host access requires a host service bound to `0.0.0.0`, via the NAT router address; this is not the same as Docker's `host.docker.internal` contract.

Investigate the actual desired direction and boundary before implementation: host-to-guest service access, guest-to-host service access, or both. Compare backend-native NAT/router access, explicit TCP port forwarding, and any supported Docker Desktop integration. Keep network access opt-in, loopback-bound on the host by default, scoped to requested ports, cleaned up on stop/remove, and observable via `info`/diagnostics. Document that Docker Sandbox behavior is a design reference only unless vmcrate adopts an explicit supported integration.

**Exit criteria:** supported host/backend combinations; direction and port syntax chosen; no unsupported dependency on private Docker internals; security defaults and lifecycle cleanup documented; integration tests cover bind address, port collision, stop/restart/remove, and error paths; real Docker Desktop test evidence is called out separately.

**Open:** vmcrate does not attach to Docker Sandboxes, provision a private Docker daemon as part of a VM, or use `sbx port publish`. Host socket forwarding is a separate, explicitly privileged capability. A vmcrate-managed VM has no `sbx` sandbox identity, so `sbx port publish` cannot be assumed to control it.

**Also open:** no distinct microVM runtime was integrated in this iteration.

### 4. Complete macOS and Linux coverage

**Status: Partial live verification.** On 2026-12-10, macOS arm64 with Tart 2.42.0 completed an isolated Ubuntu image clone, 2-vCPU/2048-MiB/20-GB sizing, start/IP, stop, and delete smoke. No Linux host was available to verify Linux/Tart or Linux/Vetu. The recorded smoke did not validate SSH key installation, mounts, managed networking, secrets/OAuth, Compose build/provision, or Docker socket transport on a real guest.

Build a host × backend × guest × capability support table. Verify installation, prerequisites, image pull/clone, resource and disk behavior, lifecycle, SSH readiness, mounts, networking, secrets, OAuth push, Compose, and build/provision on each supported combination. Preserve real platform differences instead of claiming feature parity where a backend cannot provide it. Windows remains reserved until explicitly implemented.

**Open exit criteria:** broader macOS/Tart integration coverage and actual Linux/Tart and Linux/Vetu run evidence; documented exclusions; no platform-dependent behavior inferred solely from unit or mocked tests.

### 5. OAuth security audit

**Status: Code review and targeted validation complete; live provider validation open.** The OAuth report records endpoint validation fixes, safe error messages, overflow-safe expiry parsing, refresh-token-first revocation, and 13 passing OAuth unit tests. Independent review confirmed the earlier URL disclosure, revocation, and failed-delete host-key findings were addressed in the current diff. No live identity-provider authorization was performed.

Audit provider configuration, callback state/PKCE verification, loopback listener lifetime and binding, token exchange and refresh, token-file permissions/atomic writes, revocation, logs/errors, guest delivery/wipe, failure recovery, and test coverage. Confirm the long-lived refresh token never leaves host storage and guest access tokens remain short-lived and least-privilege. Compare claims to provider primary documentation where provider-specific behavior matters.

**Open exit criteria:** live provider behavior and provider-specific revocation semantics; ensure end-to-end secret-safe failure paths remain covered. See `docs/oauth-report.md` for audit limits.

## Cross-review status

- **OAuth:** the independent review found URL disclosure in errors, unchecked expiry overflow, access-token-only logout revocation, and host-key pin removal before confirmed VM deletion. Current code adds safe errors, checked expiry, refresh then access revocation, and keeps metadata/pins on failed deletion. The OAuth report records targeted tests passing. No blocker remains from this review.
- **Backend:** independent review confirmed per-VM routing is threaded through the common API. It found two material gaps: cross-backend local VM cloning and unreadable metadata fallback. Both were fixed with preflight/fail-closed behavior and regression coverage; the backend report records the full checks passing. No blocker remains from this review.

## Explicitly open scope

- Selection, implementation and live verification of an independent microVM backend/runtime.
- Docker Desktop / Docker Sandboxes forwarding or `sbx` attachment.
- Live Linux/Tart and Linux/Vetu host verification and broader live macOS/Tart integration coverage.
- Any assumption that “qwen” means `qemu`.

### 6. Documentation and release readiness

**Status: Partial.** CLI help, README English/Russian, user cases, support matrix, and backend/OAuth/platform reports were updated. The repository contains no OpenWiki maintenance configuration or completed-run record, and OpenWiki retrieval/maintenance tools are unavailable in this session. Generated `openwiki/` pages were left untouched pending the repository's actual maintenance workflow.

**Exit criteria:** docs and CLI agree; aliases and migrations are explicit; platform checks distinguish mock from live runs; generated evidence reflects source; release notes cover behavior and known limitations.

## Workspace cleanup completed for this plan

The ignored `tmp/` directory contained 70 files (about 10 MB), including scripts, research data, logs, and diagnostic captures. Because it was user/workspace material rather than confirmed disposable output, it was moved intact to `/Users/zvladimir/Dev/Infra/tartctl-tmp-archive-20261210`, after verifying that the destination did not exist. No contents were copied into this plan. No files in `openwiki/` or `wiki/` were removed or edited.

