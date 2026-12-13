# micro-runner backlog (OpenVMM → VZ / Hyper-V micro / Firecracker)

Approved migration: remove OpenVMM entirely; local microVM runner for
macOS (Virtualization.framework helper + vsock), Windows (Hyper-V micro
profile: read-only base VHDX + differencing overlay + AF_HYPERV), Linux
(native Firecracker + jailer + vsock). Full-VM Tart/Hyper-V scenarios
must not break. Architect read-only; executors per
`docs/plan/executor-playbook.md`; lead gates and commits.

Decisions (user-confirmed 2026-12-12):
- enum+adapter removal: feature branch, 2-3 substeps, squash merge.
- Swift VZ helper target: yes, added to workspace.
- Stage order after image+agent: macOS → Windows → Linux.

Gate for every task:
`set -o pipefail; cargo fmt --all -- --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked`
plus `cargo check --locked --target x86_64-pc-windows-msvc` (0 errors).

## Stage 0 — OpenVMM removal

| Task | Scope | Main files | Status |
|---|---|---|---|
| R0.1 | Archive `docs/migration/openvmm/` → `docs/migration/archive-openvmm/` with deprecation header; update doc links that point into it (README/support-matrix cite poc-report — repoint) | docs only | todo |
| R0.2 | Remove dead code: `sandbox_runtime::microvm_session` module (+tests) and `sandbox_broker::microvm_credential_gate`; zero production callers | `src/sandbox_runtime.rs`, `src/sandbox_broker.rs` | todo |
| R0.3 | Remove profiles `openvmm-linux`/`openvmm-microvm`, `OPENVMM_CAPS`, doctor openvmm HostCheck + KVM probe wiring, config fixtures in mounts/net/security/sanitize | `src/sandboxes.rs`, `src/commands/doctor.rs`, fixtures | todo |
| R0.4a | Branch `remove-openvmm` substep 1: delete `src/backends/openvmm.rs` + `openvmm_rpc.rs` + mod decls; `BackendKind::OpenVmm/Microvm` kept as parse-only fail-closed kinds (select() bails "removed") | `src/backends/` | todo |
| R0.4b | substep 2: strip all match arms, api.rs gates/probes/tests, `openvmm_bin` config key, journal allowlist, message strings (cli/init/compose/platform/os), tui instance_profile, ps, tests/common OPENVMM_SHIM, cli/doctor tests | `src/api.rs`, `src/config.rs`, `src/backends/mod.rs`, tests | todo |
| R0.4c | substep 3: drop the two enum variants entirely; `BACKEND=openvmm` confs get clear fail-closed error via alias warning machinery; squash merge | `src/backends/mod.rs` + leftovers | todo |
| R0.5 | Retire openvmm transport from this repo (protocol/relay migrate to vmicro repo — see M1.2): remove `mod serial_rpc`/`OpenVmmSerialRpc` + x86_64 bundle openvmm fields + run_profile x86 branches; serial_relay.py source moves to vmicro, arm64 copy + pin tests removed here | `src/guest_transport.rs`, `guest/agent-linux-x86_64/`, `src/run_profile.rs`, `src/agent_kit.rs`, `tests/guest_transport.rs`, `tests/broker.rs` | done |
| R0.6 | Final docs sweep; remove obsolete runtime claims and unused stage-1 archive dependencies | docs, Cargo.toml, Cargo.lock | done |

**Stage 0 complete (2026-12-12):** OpenVMM backend and transport have been
removed. MicroVM runtime work belongs to the separate `vmicro` repository,
consumed here as a pinned binary; the full-VM tracks are Tart (macOS), vetu
(Linux), and Hyper-V (Windows).

## Repo split (decided 2026-12-12)

The micro runner moves to a **separate repository** `vmicro`
(`~/Dev/Infra/vmicro`), following the house external-pinned-binary
pattern (ADR-0001): vmcrate gets a thin `backends/micro.rs` adapter
that shells out to the pinned `vmicro` binary over a documented CLI /
socket contract — no Rust dependency, fail-closed, checksum pin
(`MICRO_BIN` config key, pattern of the removed `OPENVMM_BIN`).

vmicro owns: micro_rpc protocol (v1 framing + v2 opcodes), dialers
(AF_UNIX/vsock/AF_HYPERV), guest artifacts (`guest/micro/<arch>/`,
relay v2, init), macOS VZ Swift helper, Windows Hyper-V micro,
Linux firecracker+jailer, its own CI. Its backlog lives in that repo.

## Stage 1 (this repo) — adapter + contract

| Task | Scope | Main files | Status |
|---|---|---|---|
| M1.1 | Spec the vmcrate↔vmicro contract doc (CLI verbs: spawn/exec/copy-in/export-diff/stop; exit codes; socket layout) — co-owned with vmicro repo | `docs/micro/contract.md` | implemented (shim-tested) |
| M1.2 | Remove `mod serial_rpc`/`OpenVmmSerialRpc` from guest_transport (moves to vmicro); keep `GuestTransport` trait + TartAgentStdio | `src/guest_transport.rs`, `tests/guest_transport.rs`, `tests/broker.rs` | implemented (shim-tested) |
| M1.3 | `backends/micro.rs`: shim-tested adapter over pinned `vmicro` binary (Backend impl, `MICRO_BIN` key, host gates per vmicro contract); `BackendKind::Micro` | `src/backends/`, `src/config.rs`, `src/api.rs` | implemented (shim-tested) |
| M1.4 | Driver/mode axis (as built: no create-level `--profile full-vm\|micro` flag — VM mode derives from the driver/profile): `--driver` on create/init (`--backend` deprecated alias with a once-per-process warning; both given → conflict); `SandboxProfile.mode` (`VmMode::FullVm`/`Micro`); `MODE=` persisted in the per-VM conf; ps MODE column + TUI mode label read it (fallback `full`) | `src/cli.rs`, `src/sandboxes.rs`, commands | implemented (shim-tested) |
| M-2 | Host-side delegation policy, immutable request journal, leases, revocation, expiry reaper; no vmicro wiring or guest bundle | `src/delegation_policy.rs`, `src/delegation.rs`, `src/lib.rs` | implemented (shim-tested); stop provider seam added in M-4 |
| M-3 | Host-side delegation byte bridge with bounded frames, idle timeout, connection stats, and fake transport coverage | `src/delegation_bridge.rs`, `src/lib.rs`, `tests/delegation_bridge.rs` | implemented (shim-tested); full-duplex, timeout, teardown; Linux ARM64 guest artifact implemented |
| M-4 | Wire allowlisted delegated work through the micro adapter with immutable leases and owner-linked stop | `src/commands/delegate.rs`, `src/backends/micro.rs`, `tests/delegation_command.rs` | implemented (shim-tested) |
| M-5 | Delegation security E2E negative coverage: invalid request channels, foreign digests, quota caps, cross-owner lease replay, owner-scoped stop, sticky revocation, and session teardown | `tests/delegation_security.rs` | implemented (shim-tested) |

Cross-cutting kept here (guest-side pieces — pids.max in init, relay v2 —
live in vmicro):

| Task | Scope | Main files | Status |
|---|---|---|---|
| C1 | run_token + secret policy + SecretProvider (host side; no secret value ever enters a guest): `SecretProvider` trait with `SecretValue` (volatile zeroize-on-drop), `EnvSecretProvider`/`FileSecretProvider` (0600-only, symlink-refusing, per-call re-read), `keychain:` via macOS `/usr/bin/security` CLI (no new dependencies; service/account reference, per-call re-read), `SecretProviders` registry; `SecretBinding` entries (`host_pattern`,`port`,`path_prefix`,`method`)→`secret_ref` parsed from the optional `secret_bindings` array of the schema-1 network policy JSON (absent = none), selected by the host from the request destination (guest can never nominate, mirroring NetworkGrant); ephemeral 32-byte-hex `RunToken` minted by the runtime worker bound to run_id, delivered to the guest only as the `VMCRATE_RUN_TOKEN` env value of the agent launch command, registered for log redaction, wiped on drop | `src/secret_provider.rs` (new), `src/network_policy.rs`, `src/sandbox_runtime.rs`, `src/sandbox_session.rs`, `src/commands/run.rs`, `src/lib.rs` | done |
| C2 | proxy secret substitution + redirect scrub (broker): on `/v1/responses`, a matching policy binding replaces the ProviderStore credential with the SecretProvider value re-resolved per request (rotation without restart, same re-read pattern as `ProviderStore`); guest-supplied Authorization is structurally impossible (wire envelope carries only the body and refuses unknown fields; bridge.py drops guest Authorization), so the fail-closed choice is: the policy value is the only credential the route can attach and resolution failure fails the request; redirects are refused outright (`max-redirs = 0`), so Authorization/Cookie are never re-emitted on redirect or host change; the CONNECT relay is opaque TCP — no HTTP-layer strip applies there, that path stays covered by per-destination policy gating (grant nomination refused, public-DNS re-check, 10 ms liveness revocation) | `src/sandbox_broker.rs`, `guest/agent-linux-arm64/bridge.py` (unchanged; existing drop documented) | done |
| C3 | wall-clock run budget: `wall_clock_timeout_secs` optional in the schema-1 runtime config (default 3600, validated > 0, written by the run path), RunToken TTL = the budget; enforcement loop done: the runtime control loop checks the budget once per iteration (same pattern as the bootstrap-grace check), and on expiry emits the `wall_clock_expired` event + audit lines (run_id + elapsed), revokes every egress grant (`PolicyState::revoke_all`), pushes the emptied policy to a live bridge, then follows the client-Stop teardown (published ports, broker bridge, owned VM, phase → Failed). Honest scope: enforcement covers the control-loop lifetime — it does not interrupt a single op mid-flight; each op stays bounded by its own deadline (exec 30 s, activation 180 s, control reads 5 s), so expiry is observed within one bounded op. Deadline is loop state, not a thread — nothing to cancel on normal exit. Shim tests pin the decision math (budget caps the run total even when every op is short) and the audit emission; live expiry stays a live-gate item | `src/sandbox_runtime.rs`, `src/network_policy.rs`, `src/commands/run.rs` | done |
| C4 | isolation classes pinned: (a) `..`/symlink-out never match the mount whitelist (canonicalize-before-match; micro-path copy refusals live host-side in vmicro — noted); (b) run token is not an egress credential — a non-granted destination is denied before DNS/connect and guest grant nomination is refused at the frame layer (04214c8); (c) cross-host redirect refused — `max-redirs = 0` pinned on the generated curl config + a 302 fixture fails header validation before any body is forwarded; (d) wall-clock expiry pinned by the C3 tests; pids.max is guest-side, owned by the vmicro agent — deferred there; (e) oversized/malformed broker frames fail closed at the pump frame reader (length out of range, undecodable JSON, truncated mid-body each tear the bridge down); decode-level bounds already in `tests/broker.rs`. Measurements scaffolded, no live claims: `agent_ready` (worker start → first probe answer), `session_teardown` (teardown procedure elapsed), `wall_clock_expired` — all shim-tested against the state log; live numbers deferred to the live gates | `src/sandbox_broker.rs` tests, `src/sandbox_runtime.rs` tests, `src/security.rs` tests, `src/secret_provider.rs` tests, `tests/network_policy.rs` | done |

**Stage 1 complete (2026-12-13):** M1.1–M1.4 and C1–C4 are done. C4's
`pids.max` control is guest-side and belongs to the vmicro agent.

## Live gates

| Gate | Status | Evidence / next condition |
|---|---|---|
| macOS Virtualization.framework live boot | Verified | Live micro guest boot verified. |
| Windows host (`hyperv-micro`) | Host-probed | PowerShell argv planners tested; live verification requires a Hyper-V host. |
| Linux Firecracker host | Host-probed | jailer+netns+seccomp and vsock-over-UDS Firecracker framing; live verification requires a KVM host. |
| Live measurements | Pending | Capture `agent_ready`, `session_teardown`, and `wall_clock_expired` on live runs; current measurements are shim-tested only. |

The vmicro runtime additionally has contract/protocol v2 implemented and tested
(59 tests, including live AF_UNIX interop), Alpine 3.25.0 and linux-lts 7.3.8
images built and digest-pinned in CI, and a Rust vmagent PID-1 agent using
vsock. These establish implementation/test evidence, not a live guest boot.

- Windows: run the lib test suite on windows (GH runners hang 40+ min in `cargo test --lib` codegen/link/run; needs a self-hosted windows runner or a hang investigation) — compile gate via `cargo check --all-targets` is enforced in CI.
