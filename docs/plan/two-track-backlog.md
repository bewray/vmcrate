# Two-track backlog (autonomous window)

Deadline: 2026-12-13 07:00 MSK (ongoing overnight window).

**Scope.** Two tracks from the approved plan:
- **Track A — full GUI VMs on all 3 host OSes**: Tart (macOS, done),
  Vetu (Linux, done), new **Hyper-V backend** for Windows (GUI via
  Enhanced Session / vmconnect).
- **Track B — microVM, a Firecracker analogue for all 3 OSes**:
  OpenVMM-based (ADR-0001/0002/0003), strictly **headless** —
  exec/serial control channel only, no guest IP. All graphics live on
  Track A.

Ground rules: architect read-only; GLM-5.3-Flash executors do the work
per `docs/plan/executor-playbook.md`; lead verifies every slice with the
gate and commits only green changes. No new runtime dependencies.

Design sources: `docs/adr/000{1,2,3}-*.md`,
`docs/migration/openvmm/{poc-report,nvx-adapter-design,platform-support}.md`,
`docs/architecture/orchestrator-and-sandboxes.md`, ROADMAP §8.

## Track A — full GUI VMs

| Task | Priority | Scope | Main files | Status |
|---|---|---|---|---|
| A1.1 | P0 | `fsx.rs` cfg-seams `fsx::unix`/`fsx::windows` (perms, symlink, atomic-rename); unit tests for both seams | `src/fsx.rs`, tests | done (1938e3e) |
| A1.2 | P0 | `platform.rs`: `HostOs::Windows` system zones, ps without procps (`tasklist`/WMI), cmdline without `/proc` | `src/platform.rs`, tests | done (3aba795) |
| A1.3 | P1 | Remove mandatory `expect` (native askpass/stdin/BatchMode carrier; expect stays optional) | `src/ssh.rs`, `src/commands/remote.rs`, `tests/ssh_transport.rs` | done (a0dea34) |
| A1.4 | P1 | `logging.rs`, `secrets.rs` cfg-seams; reuse `store_lock.rs` for locking | `src/logging.rs`, `src/secrets.rs` | done (b2bf653) |
| A1.5 | P1 | CI job `check-windows` (bootstrap: `continue-on-error` until A1.6 greens MSVC check) | `.github/workflows/ci.yml` | done (d0d071a) |
| A1.6 | P0 | **Windows-compile seam sweep** (see A1.6a/A1.6b split below) | — | split |
| A1.6a | P0 | Core-module seam sweep (store_lock, state, workspace, sandbox_runtime, sandbox_session, sandbox_broker, isolated_network, operation_journal, operation_lock, network_policy, confirmation) with msvc pre-flight | core modules | done (15dc309) |
| A1.6b | P0 | Backends/commands seam sweep + follow-ups; msvc check 0 errors; CI `continue-on-error` removed | backends, commands, config | done (e969886) |
| A2.1 | P0 | `BackendKind::HyperV` (+aliases), fail-closed `select()`, Windows-only host gate | `src/backends/mod.rs`, `src/api.rs` | done (747b563) |
| A2.2 | P0 | Hyper-V `Backend` adapter (PowerShell, shim-tested): lifecycle ops, differencing clone, vmconnect GUI, per-VM registry; gates flipped from A2.1 | `src/backends/hyperv.rs`, `tests/` | done (6c93169) |
| A2.6 | P2 | `api::list_quiet` enumerates HyperV; `HYPERV_POWERSHELL`/`HYPERV_VMCONNECT` config keys with env fallback; live Windows-host gate still open | `src/api.rs`, `src/config.rs`, `src/backends/hyperv.rs` | done (7b4a15d) |
| A2.3 | P1 | Hyper-V mounts: one-way Copy-VMFile push at start (`host_mounts = limited`), chunked bounded scripts, sync-back refused; `validate_features` admits mounts | `src/backends/hyperv.rs`, `src/api.rs` | done (6ab495f) |
| A2.4 | P1 | Sandbox profiles `hyperv-windows`/`hyperv-linux` — landed as reserved rows inside B3.4; un-reserving needs a live Windows host + Windows-guest gate (`platform::validate_guest_os`) + `image_windows` config key | `src/sandboxes.rs` | done-in-B3.4 (8f003f2) |
| A2.5 | P2 | Gated live E2E `VMCRATE_E2E_HYPERV=1 cargo test --test e2e` | `tests/e2e.rs` | todo |
| A3.1 | P2 | Unified GUI flag semantics across backends (Tart window / Hyper-V vmconnect / Vetu honest no-GUI); E2E `create --gui`→`start --gui` | `src/api.rs`, commands | todo |
| A3.2 | P2 | `doctor`: advisory host_check lines — HVF/tart/openvmm (macOS), KVM read/write + hints (Linux), Hyper-V feature (Windows) | `src/commands/doctor.rs`, tests | done (5c3fec9) |

## Track B — microVM (Firecracker analogue)

| Task | Priority | Scope | Main files | Status |
|---|---|---|---|---|
| B1.1 | P0 | OpenVMM process supervisor | new `src/backends/openvmm_rpc.rs`, `src/backends/mod.rs` | done (f42de94) |
| B1.2 | P0 | `Backend` ops for OpenVMM, shim-tested; `ip` = explicit "control-channel transport only" error | `src/backends/openvmm.rs`, `tests/` | done (babe4d7) |
| B1.3 | P1 | Disk story spike: v1 narrowed to direct-kernel; `full-vm` fail-closed naming the report; reopen plan recorded | `docs/migration/openvmm/disk-uefi-report.md`, `src/backends/openvmm.rs` | done (1efdbde) |
| BLIVE | P0 (day) | **Live OpenVMM gate on macOS** (needs the lead/user, not a night executor): real `--rpc` boot of `microvm-minimal` to (a) pin the `--disk ...,on=<controller>` argv correction (B1.3 finding), (b) live-verify serial control protocol v1 end-to-end with the guest relay (B2.3), (c) confirm console termios, (d) re-label evidence host-probed/live-verified where earned; preflight: `cargo check --locked --target x86_64-pc-windows-msvc` already green | `src/backends/openvmm.rs`, `src/guest_transport.rs`, docs | todo |
| B2.1 | P0 | `GuestTransport` trait: `TartAgentStdio` (existing logic, back-compat alias) + `OpenVmmSerialRpc` (vmcrate serial control protocol v1, fail-closed); live wire verification pending | `src/guest_transport.rs`, tests | done (38c88b1) |
| B2.2 | P1 | Guest bundles for x86_64 (openvmm/linux-x86_64 tuple); agent init over serial documented | `guest/agent-linux-x86_64/` | done (2dc0a19) |
| B2.3 | P0 | Guest-side serial relay (protocol v1 on the console, no network) + bundle-identity wiring in run_profile/agent_kit | `guest/agent-linux-*/`, `src/run_profile.rs`, `src/agent_kit.rs` | done (e2a46bf) |
| B3.1 | P0 | `BackendKind::Microvm` split from Vetu alias (deprecated warning, routes to OpenVMM microvm profiles, full-vm excluded) | `src/backends/mod.rs` | done (eb17d1b) |
| B3.2 | P1 | Prebaked microvm image recipe (unexecuted, fail-closed digests) + SaveVM/RestoreVM research with gate order | `guest/images/microvm/`, `docs/migration/openvmm/snapshot-restore.md` | done (aaacc31) |
| B3.3 | P1 | microVM-per-session factory: fresh no-NIC instance per run, serial transport, host-side credential gate, honest teardown; broker stream pump fenced pending serial v2 | `src/sandbox_runtime.rs`, `src/sandbox_broker.rs` | done (5ac3751) |
| B3.6 | P1 (day) | Serial protocol v2: persistent stream opcode (duplex) to unfence the broker bridge pump / egress grants / port publishing for microvm sessions; extend guest relay + `OpenVmmSerialRpc`; per-exec deadline field (B2.3 finding); gate on BLIVE live wire first | `src/guest_transport.rs`, `guest/agent-linux-*/serial_relay.py` | todo |
| B3.4 | P1 | Platform enablement + profiles `openvmm-microvm`, `openvmm-linux` (activated), `hyperv-*` (reserved); facility probes (/dev/kvm, structural HVF, WHP deferred) | `src/api.rs`, `src/sandboxes.rs` | done (8f003f2) |
| B3.5 | P2 | Benchmarks: boot time, exec latency, memory overhead vs Tart/Vetu | `docs/migration/openvmm/benchmarks.md` | todo |

## Track C — release

| Task | Priority | Scope | Main files | Status |
|---|---|---|---|---|
| C1 | P2 | TUI BACKEND+MODE columns, ps BACKEND column, sandboxes table fix | `src/commands/tui.rs`, `src/commands/ps.rs` | done (af67a17) |
| C2 | P2 | CI matrix: macOS Tart live + OpenVMM gated, Linux KVM-probe, Windows check + gated smoke; cargo-deny for pinned OpenVMM binary | `.github/workflows/ci.yml` | todo |
| C3 | P2 | Support-matrix/implementation-plan/READMEs: two-track evidence matrix, 5 stale claims fixed | docs | done (a2e0ecc) |

## Ordering

- A1 ∥ B1.1 (independent; parallel executors).
- A2 after A1.1–A1.2; B2 after B1.1; B3 after B2.1; A3/C last.
- Verification gate for every task: `cargo fmt --all -- --check`,
  `cargo clippy --all-targets --locked -- -D warnings`,
  `cargo test --locked`. Executors do not commit; the lead does.
