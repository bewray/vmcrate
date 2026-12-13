# Two-track handoff — what remains and why (2026-12-13 morning)

Night window result: 29/30 backlog rows closed, commits `38c88b1`..`b593ec6`,
593 tests green, full gate passing. Everything below is recorded so a fresh
session can pick up without re-deriving context.

## Why OpenVMM (the Firecracker-analogue layer)

The requirement was a Firecracker-like microVM layer for all 3 host OSes.
Firecracker itself is Linux/KVM-only, so a literal port is impossible.
Decision trail (all pre-existing, verified this night):

- **ADR-0001**: external pinned OpenVMM binary behind a small in-crate
  adapter — no Rust SDK dependency, no vendored hypervisor.
- **ADR-0002**: one backend, two machine profiles (full VM vs microVM);
  microVM ≠ sandbox isolation by itself.
- **ADR-0003 (NVX)**: OpenVMM-based microVM runtime — Linux/Windows via
  KVM/WHP, macOS via HVF.
- **Coverage**: OpenVMM runs on macOS ARM64 (HVF), Linux KVM x86_64/aarch64,
  Windows WHP x64/ARM64 — the only credible single-hypervisor layer for all
  three hosts. `docs/migration/openvmm/platform-support.md`.
- **Live proof already existed**: `poc-report.md` — OpenVMM v0.6.0 on this
  M3 Max booted ARM64 Linux direct-kernel via the `--rpc` gRPC/ttrpc socket,
  serial exec worked. That de-risked the whole track.

What we built on it: supervisor (`openvmm_rpc.rs`, one process per VM, 0700
run dir, real-socket readiness probe, backoff restarts, group-kill teardown)
→ full `Backend` impl (direct-kernel argv, no NIC ever, instance registry
with pid-reuse guard, image manifests with digest verification) →
`GuestTransport` trait with our own **vmcrate serial control protocol v1**
(used instead of the PoC's ttrpc because pinning protobuf/ttrpc would need
new dependencies; the wire is ours, fail-closed on every malformation) →
guest-side relay (python3, no network, no shell) → microVM-per-session
factory (fresh instance per run, host-side credential gate, NIC-less by
construction — the Strands Box model).

## What remains — and why each item is still open

| Item | Why it cannot be closed by a night executor |
|---|---|
| **BLIVE (P0)**: live OpenVMM boot on this Mac — pin `--disk ...,on=<controller>` argv (B1.3 found our current bare `file:` form may be rejected by the pinned binary), live-verify serial v1 end-to-end with the relay, confirm console termios, time cold boot+PING | Requires running a real hypervisor; the project's core convention is that shim tests are never claimed as live proof. ~10-15 min of hands-on with the real binary. |
| **B3.6**: serial protocol v2 (persistent duplex stream opcode + per-exec deadline) | Design depends on BLIVE findings; v1 is one-shot PING/EXEC, so the broker bridge pump / egress grants / port publishing for microVM sessions are deliberately fenced fail-closed. |
| **Hyper-V live gate** (A2.5): real Windows host with the Hyper-V feature — Copy-VMFile needs the guest integration services; profiles `hyperv-*` stay reserved; Windows-guest selection blocked at `platform::validate_guest_os` until then | No Windows machine was available tonight; adapter is shim-tested only. |
| **B3.5**: benchmarks (boot time, exec latency, memory overhead vs Tart/Vetu/Hyper-V) | Meaningless without live runs; cold-boot timing is explicitly step 1 of the recorded gate order. |
| **B3.2 image build**: the recipe script is `bash -n`-clean but never executed (needs a Linux host); digests honestly PLACEHOLDER | Building/pinning a real image is a live activity; inventing digests violates evidence honesty. |
| **UEFI/full-vm**: v1 narrowed to direct-kernel (B1.3) — firmware unpinned, no bootable image; reopen plan in `disk-uefi-report.md` | Deliberate scope cut: a shim-tested UEFI plan would be a paper capability. GUI stays on Track A full VMs (Tart/Hyper-V), which is what the user asked for. |

Small cleanups: `ARCHITECTURE.md` sits in `.git/info/exclude` (local-only) —
decide whether to return it to version control; `flate2`/`tar` are unused
manifest deps (pre-existing warnings); wiki pages still carry pre-two-track
backend wording; A3.1 (unified GUI flag semantics across backends) was
superseded in practice by per-backend capability labels + vmconnect landing.

## Verification commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked                 # 593 tests
cargo check --locked --target x86_64-pc-windows-msvc   # 0 errors
```

Live gates (deliberately off by default): `VMCRATE_E2E=1` (Tart), future
`VMCRATE_E2E_OPENVMM=1` / `VMCRATE_E2E_HYPERV=1`.
