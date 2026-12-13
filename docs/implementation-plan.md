# Implementation plan: microVM backends and host forwarding

> **Superseded status (2026-12-12):** OpenVMM was removed from vmcrate,
> including its backend and guest transport. MicroVM runtime is owned by the
> separate `vmicro` repository and consumed as a pinned binary. Full-VM tracks
> are Tart (macOS), vetu (Linux), and Hyper-V (Windows). The OpenVMM sections
> below are historical implementation notes, not current support claims.

This plan separates delivered changes from open work. Compose per-service backend selection and routing are implemented. Linux passes both Tart and Vetu adapter host checks, and the mixed plan has shim-based CI coverage; no real mixed-backend VM project was run. Explicit host Docker socket forwarding is implemented. The two-track window (2026-12-10..12) added the OpenVMM microVM backend and the Hyper-V Windows backend, both **implemented and shim-tested only** — no live OpenVMM adapter run (gate: BLIVE) and no live Windows host yet. Live Linux/Tart and Linux/Vetu verification and private Docker Sandboxes integration remain open. Status reflects the workspace on 2026-12-12, including the Tart live smoke recorded in `docs/platform-completion-report.md` and the evidence matrix in `docs/support-matrix.md`.

## Current verified baseline

- The implemented backend kinds are Tart, Vetu, OpenVMM (plus the `Microvm` dispatch twin below) and Hyper-V. OpenVMM and Hyper-V adapters are **implemented (shim-tested)**: their names parse in `--backend` and `.conf` metadata, `select()` returns the adapter, and hypervisor operations run against shim binaries in tests — no live VM execution of either adapter yet. AVF and QEMU remain reserved and fail closed. `apple` aliases `avf`. The legacy spellings `microvm`, `micro-vm`, and `microsandbox` now parse to a dedicated `Microvm` kind (deprecation warning) that routes to the OpenVMM backend with the `microvm-*` machine profiles; pre-existing VMs recorded as `vetu` keep routing to Vetu. A separate microVM SDK was evaluated earlier; OpenVMM is the implemented microVM backend. The word “qwen” is unresolved and is not treated as `qemu`.
- The default backend is Tart on macOS and vetu on Linux; Windows has no default-admission yet (the Hyper-V host gate admits Windows only, and live verification is pending). `init --backend` now persists the selected canonical default (`tart` or `vetu`); `create --backend` selects and persists a backend per VM. Named lifecycle operations resolve the VM backend from its `.conf` metadata, with the configured default used for legacy metadata.
- Tart supports macOS and Linux guests. Vetu supports Linux guests and rejects GUI, host directory mounts, and Rosetta. OpenVMM microVM profiles are Linux-guest, headless-only, no-NIC, control-channel transport (no guest IP). Hyper-V carries Windows and Linux guest capability tables, but its `hyperv-windows`/`hyperv-linux` sandbox profiles stay reserved until a live Windows host and the Windows-guest gate land. The managed peer network workflow is currently Tart-only. Backend-neutral guest commands reach guests through SSH/SCP (or, for OpenVMM, the serial control channel) and require a compatible running VM and guest environment.
- `ps` combines Tart and Vetu registries. Compose services inherit the configured default or select `backend: tart|vetu` individually; managed `links` require Tart on both endpoints.
- Backend aliases are documented alongside their canonical names in CLI help and the support docs. No mapping from “qwen” to `qemu` is confirmed.
- Docker host socket access is an explicit privileged SSH-forwarding feature. It is not an `sbx` attachment or a private Docker daemon integration.
- The separate runtime maturity, compatibility and security assessment is in `docs/runtime-assessment.md`; it adds no product dependency beyond the OpenVMM adapter work it informed.
- Windows-host coverage is compile-level: the MSVC seam sweep finished with `cargo check --locked --target x86_64-pc-windows-msvc` green (0 errors) and the pinned CI `check-windows` job is a hard gate. No Windows host run has happened.
- `doctor` prints advisory host hypervisor diagnostics (`host_check` lines, A3.2): HVF posture + `tart` + `openvmm` on macOS, `kvm`/`kvm_write` + `vetu` on Linux, the Hyper-V feature probe on Windows. They observe; they never gate admission.

## Backend and command capability matrix (current behavior)

`Yes` means the command's backend operation exists. It does not guarantee a real VM execution was run in this workspace — for the OpenVMM and Hyper-V columns every `Yes` is shim-tested only. `Limited` means the command exists but a capability is rejected or unavailable for that backend. `No` means the capability is intentionally absent for that backend. `Reserved` means selection fails closed before the operation.

| Command family | Tart | vetu | Hyper-V | OpenVMM / `microvm` | AVF / QEMU | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| `init` | Yes | Yes | Yes (shim-tested) | Yes (shim-tested) | Reserved | Verifies the configured backend; generates the host SSH key. |
| `pull`, `create` | Yes | Yes | Yes (shim-tested) — local VHDX/VHD parent images; remote registry pull fails closed | Yes (shim-tested) — digest-verified image bundles; the production base image is still a placeholder | Reserved | Create must use a guest OS supported by the selected backend. |
| `start`, `restart`, `stop`, `rm`, `ps`, `logs`, `info` | Yes | Yes | Yes (shim-tested) | Yes (shim-tested) | Reserved | VM lifecycle/probes dispatch through `api` to one configured backend. |
| `ip` | Yes | Yes | Yes (shim-tested; best-effort from `Get-VMNetworkAdapter`) | Fail-closed by design — control-channel transport only, no guest IP | Reserved | OpenVMM refuses `ip` with the explicit control-channel error. |
| `ssh`, `exec`, `keyinstall`, `cp`, `provision` | Yes | Yes | Yes (command path via the reported IP; never exercised on a real guest) | Limited — serial control transport (`OpenVmmSerialRpc`) implemented shim-tested, but end-to-end admission stays fail-closed until a real guest bundle/image and the live wire check land | Reserved | Guest-side work uses SSH/SCP (or the OpenVMM serial channel); guest image must provide the expected access. |
| `mount`, `sync` | Yes | Limited | Limited (`host_mounts = limited`) — one-way push-copy snapshot into the guest at start via `Copy-VMFile`; no live sync, `ro` not enforceable on the guest copy, no sync-back, drive-letter sources refused by the mount-spec grammar | No — headless microVM profiles carry no host mounts | Reserved | Vetu rejects host directory mounts; Tart supports them subject to mount policy. |
| `secret` | Yes | Yes | Yes (host-side; push/wipe need a reachable guest) | Limited (host-side storage only; delivery waits on the serial transport proof) | Reserved | Host-side storage is backend-independent; push/wipe require a reachable guest. |
| `oauth` | Yes | Yes | Yes (host-side; push/wipe need a reachable guest) | Limited (same as secrets) | Reserved | Tokens are host-held; push/wipe require SSH into the guest. Review OAuth security independently. |
| `os list` / sandbox profiles | Yes | Yes | Limited — `hyperv-windows` / `hyperv-linux` profiles are reserved rows | Yes — `openvmm-linux` / `openvmm-microvm` profiles activated, gated by the facility probe | Reserved | Catalog reflects the selected backend's guest capability. |
| `net pair`, `compose net`, Compose `links` | Yes | Limited | Limited — peer networking rejected | Limited — no NIC by policy; managed networking rejected | Reserved | Managed guest-to-guest networking currently requires Tart's reachable sibling NAT network. |
| `build` / provisioning recipes | Yes | Yes | Yes (command path) | Limited (blocked on guest transport proof) | Reserved | Uses create/start/exec operations; compatibility follows guest and backend limits. |
| Compose services | Yes | Yes | Yes (host-gated) | Yes (host-gated) | Reserved | Each service can select a backend; links require both services on Tart. Only Tart/Vetu mixed routing has CI coverage. |
| GUI display | Yes (window) | No | Yes (`vmconnect` Enhanced Session viewer; shim-tested) | No — headless-only by policy | Reserved | Vetu and OpenVMM microVM are headless; Hyper-V GUI fails closed if the viewer binary is missing. |
| Rosetta | Yes, Linux guest on supported Apple Silicon host | No | No | No | Reserved | Backend and guest/host architecture constraints apply. |

This matrix records the supported adapters and their known limits. Named VM operations route from the backend persisted in that VM's metadata; Compose routes each service from its `backend` field or the process default. Linux passes the Tart, Vetu and OpenVMM host gates; no real mixed-backend project was run. Mocked and shim tests do not establish live host/hypervisor behavior. A limited macOS/Tart Ubuntu lifecycle smoke passed; Linux/Tart, Linux/Vetu, OpenVMM adapter and Hyper-V live checks remain open.

## OpenVMM additional backend (Track B, implemented shim-tested)

OpenVMM (Microsoft) is implemented as an additional backend for headless microVM support:
- **Hosts:** Linux (KVM, x86_64/aarch64), Windows (WHP, x86_64/aarch64 — structurally admitted, probe fail-closed), macOS ARM64 (HVF)
- **Guests:** Linux only
- **Machine profiles:** `microvm-minimal` (direct kernel + initrd, ephemeral RAM root, no NIC) and `microvm-persistent` (private raw-disk copy); `full-vm` fails closed naming the disk/UEFI report (`docs/migration/archive-openvmm/disk-uefi-report.md`)
- **Capability policy:** headless-only, no host directory mounts, no Rosetta, no managed peer networking, no guest IP — `ip`/`require_running` fail closed with the explicit control-channel error
- **Host-gate:** `backend_host_supported_for_kind(OpenVmm)` validates host OS + architecture, then the B3.4 facility probe requires readable `/dev/kvm` on Linux; macOS HVF presence is structural (aarch64); Windows WHP is deliberately not probed while the adapter is unix-gated
- **Status:** implemented (shim-tested) — lifecycle via the per-VM RPC supervisor, guest transport over the vmcrate serial control protocol v1 (`OpenVmmSerialRpc`, fail-closed on malformed replies), guest-side serial relay shipped in both agent bundles. Upstream PoC runs on this M3 Max host live-verified direct-kernel boot and an RPC lifecycle with upstream test artifacts; the adapter's own combined `--rpc` boot argv awaits the live gate (BLIVE)
- **Config:** `openvmm_bin` in `Config`, overridable via `VMCRATE_OPENVMM_BIN` env or `OPENVMM_BIN` in `config.toml`

## Hyper-V additional backend (Track A, implemented shim-tested)

Hyper-V (Microsoft) is implemented as an additional backend for Windows hosts:
- **Hosts:** Windows x86_64/aarch64 only (`backend_host_supported_for_kind(HyperV)` refuses every other host; off-Windows the adapter fails closed per operation)
- **Guests:** Windows and Linux capability tables exist; the `hyperv-windows`/`hyperv-linux` sandbox profiles stay **reserved** until a live Windows host, the Windows-guest gate (`platform::validate_guest_os`) and an `image_windows` config key land
- **Adapter surface:** PowerShell contract (`Get-VM`/`Start-VM`/`Stop-VM`/`Remove-VM`), `New-VHD` differencing clone, `Set-VM` resources, grow-only `Resize-VHD`, `Get-VM` state truth, best-effort `ip` from `Get-VMNetworkAdapter`, per-VM registry in the vmcrate state dir, GUI start via the `vmconnect` Enhanced Session viewer
- **Capability policy:** GUI via vmconnect; host mounts are `limited` — a one-way push-copy snapshot at start (`Enable-VMIntegrationService` + chunked `Copy-VMFile`), no virtiofs/live sync/`ro` enforcement/sync-back, drive-letter sources (`C:\…`) refused by the mount-spec grammar; managed peer networking rejected; Rosetta not offered
- **Status:** implemented (shim-tested) — every operation is covered by a fake `powershell.exe` shim suite that runs in the macOS/Linux gate; no live Windows host or CI Windows run has happened. `ps`/`list` do not enumerate the Hyper-V registry yet (follow-up work).

## Windows host compile status

The Windows-compile seam sweep (A1.6a/A1.6b) landed cfg-seams across core modules, backends, commands, transport and TUI; MSVC `cargo check` went from 229 errors to 0, and the pinned CI `check-windows` job is a hard gate (`continue-on-error` removed). This proves compilation, not behavior: live Windows verification (Hyper-V feature probe, vmconnect, mounts) remains open behind a real host.

## Phases

### 1. Backend selection and naming

**Status: DONE for Tart/Vetu selection and Compose routing.** `init --backend` persists the default. `create --backend` stores canonical backend metadata on the VM, and named operations route from that metadata. Compose accepts a backend per service, plans and validates selected services before mutations, and dispatches image pulls, builds, and clones to that backend. Existing metadata without `BACKEND` falls back to the process default. Cross-backend local image clones and mixed-backend managed links are rejected before mutation.

Still open beyond this implementation:

- A distinct microVM runtime remains open at the live level: the OpenVMM adapter is delivered shim-tested, but no vmcrate-driven OpenVMM VM has run (BLIVE gate).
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

**Also open:** the OpenVMM microVM backend is integrated shim-tested; its live adapter gate (BLIVE) and a production guest bundle/image are still pending.

### 4. Complete macOS and Linux coverage

**Status: Partial live verification.** On 2026-12-10, macOS arm64 with Tart 2.42.0 completed an isolated Ubuntu image clone, 2-vCPU/2048-MiB/20-GB sizing, start/IP, stop, and delete smoke. No Linux host was available to verify Linux/Tart or Linux/Vetu. The recorded smoke did not validate SSH key installation, mounts, managed networking, secrets/OAuth, Compose build/provision, or Docker socket transport on a real guest.

Build a host × backend × guest × capability support table. Verify installation, prerequisites, image pull/clone, resource and disk behavior, lifecycle, SSH readiness, mounts, networking, secrets, OAuth push, Compose, and build/provision on each supported combination. Preserve real platform differences instead of claiming feature parity where a backend cannot provide it. Windows compiles (green MSVC check, hard CI gate) and the Hyper-V adapter is implemented shim-tested, but no live Windows host run has happened; live OpenVMM adapter verification waits on the BLIVE gate.

**Open exit criteria:** broader macOS/Tart integration coverage and actual Linux/Tart and Linux/Vetu run evidence; documented exclusions; no platform-dependent behavior inferred solely from unit or mocked tests.

### 5. OAuth security audit

**Status: Code review and targeted validation complete; live provider validation open.** The OAuth report records endpoint validation fixes, safe error messages, overflow-safe expiry parsing, refresh-token-first revocation, and 13 passing OAuth unit tests. Independent review confirmed the earlier URL disclosure, revocation, and failed-delete host-key findings were addressed in the current diff. No live identity-provider authorization was performed.

Audit provider configuration, callback state/PKCE verification, loopback listener lifetime and binding, token exchange and refresh, token-file permissions/atomic writes, revocation, logs/errors, guest delivery/wipe, failure recovery, and test coverage. Confirm the long-lived refresh token never leaves host storage and guest access tokens remain short-lived and least-privilege. Compare claims to provider primary documentation where provider-specific behavior matters.

**Open exit criteria:** live provider behavior and provider-specific revocation semantics; ensure end-to-end secret-safe failure paths remain covered. See `docs/oauth-report.md` for audit limits.

## Cross-review status

- **OAuth:** the independent review found URL disclosure in errors, unchecked expiry overflow, access-token-only logout revocation, and host-key pin removal before confirmed VM deletion. Current code adds safe errors, checked expiry, refresh then access revocation, and keeps metadata/pins on failed deletion. The OAuth report records targeted tests passing. No blocker remains from this review.
- **Backend:** independent review confirmed per-VM routing is threaded through the common API. It found two material gaps: cross-backend local VM cloning and unreadable metadata fallback. Both were fixed with preflight/fail-closed behavior and regression coverage; the backend report records the full checks passing. No blocker remains from this review.

## Explicitly open scope

- Live verification of the OpenVMM adapter (BLIVE: combined `--rpc` boot argv, serial control protocol end-to-end, disk argv correction) and a production microVM guest bundle/image.
- Live verification of the Hyper-V adapter on a real Windows host, the Windows-guest gate, `image_windows`, Hyper-V `ps` enumeration, and the gated live E2E (`VMCRATE_E2E_HYPERV`).
- Docker Desktop / Docker Sandboxes forwarding or `sbx` attachment.
- Live Linux/Tart and Linux/Vetu host verification and broader live macOS/Tart integration coverage.
- Any assumption that “qwen” means `qemu`.

### 6. Documentation and release readiness

**Status: Partial.** CLI help, README English/Russian, user cases, support matrix (now carrying the full host × backend × guest × GUI × mode evidence matrix), and backend/OAuth/platform reports were updated for the two-track window; CLI help and wiki pages still need the same OpenVMM/Hyper-V/microvm-alias refresh.

**Exit criteria:** docs and CLI agree; aliases and migrations are explicit; platform checks distinguish mock from live runs; generated evidence reflects source; release notes cover behavior and known limitations.

## Workspace cleanup completed for this plan

The ignored `tmp/` directory contained 70 files (about 10 MB), including scripts, research data, logs, and diagnostic captures. Because it was user/workspace material rather than confirmed disposable output, it was moved intact to `/Users/zvladimir/Dev/Infra/tartctl-tmp-archive-20261210`, after verifying that the destination did not exist. No contents were copied into this plan. No files in `wiki/` were removed or edited.

