# ADR 0003: Optional NVX microVM provider

> **Superseded historical decision.** OpenVMM has been removed from vmcrate.
> MicroVM runtime now belongs to the separate `vmicro` repository, consumed as
> a pinned binary. Full-VM tracks are Tart (macOS), vetu (Linux), and Hyper-V
> (Windows). The proposal below records prior research only.

Status: accepted design addition; no selectable or installed NVX backend yet.

## Context

The user requested NVX in the adapter after choosing additive OpenVMM full-VM/microVM configurations. Tart/Vetu and their data remain unchanged. Standalone OpenVMM was actually tested on macOS ARM64; this does not establish NVX support there.

NVX is an OpenVMM-based microVM runtime with its own Linux guest kernel/initrd, layered filesystem, guest init/agent and lifecycle semantics. It is a preview dependency, not a transparent replacement for existing VM image registries or standalone OpenVMM v0.6.0.

## Decision

Add an explicit NVX provider to the runtime integration plan alongside direct OpenVMM. Keep the provider boundary small and capability-driven. Do not force NVX into the existing `Backend` trait by inventing IP addresses, SSH, Tart image cloning, disk resize, full-VM firmware or GUI support.

Prefer NVX's documented Rust lifecycle/agent API behind a private adapter over parsing CLI output. NVX manages an external OpenVMM process; keep both its types and protocol details inside the adapter. The current product dependency list is unchanged. Introduce the SDK and any necessary async dependencies only with the functional adapter and its host gates/tests. Avoid building a generic runtime framework before concrete operations need it.

Persist provider identity and resolved configuration per environment, including its own state/layers/scratch identity. Keep existing backend IDs and aliases unchanged: notably `microvm` currently aliases Vetu and must not silently become NVX. No automatic provider fallback, image conversion or default change is allowed.

NVX is for verified Linux-workload microVM configurations; direct OpenVMM remains the full-VM route and the tested macOS ARM64 microVM route. Keep machine profile and sandbox security policy independent of provider. Reject unsupported host/architecture, guest format and requested capabilities before any environment/state mutation.

## Pins for evaluation

- NVX commit `ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c`, crate version observed `0.2.0-alpha.1`.
- Its OpenVMM gitlink `8276c7830f4a3b0497b945172d29d3b03de48a6c` (development branch `feature/microvm/dev`).
- Direct OpenVMM PoC independently used `f5fbeb5b0eacb8540bdf2a7103d747e756260b65`.

Do not interchange these engine revisions or resolve a moving branch at runtime. Pin guest artifacts and package digests as well. Do not use NVX's first-run nearest-release fallback as reproducible provisioning.

## Admission and remaining evidence

NVX documents Linux KVM/MSHV and Windows WHP runners. No macOS/HVF runner is established: NVX admission on macOS must fail before creating state, while direct OpenVMM remains independently eligible. Exact architecture/backend combinations, packaging and required guest artifacts need verification on their target hosts. NVX has not been built or run locally; do not mark it supported or production-ready in CLI/help.

Before enabling a functional provider, verify provision/create, start, agent command stdout/stderr/status, stop, cleanup, crash recovery and persistent identity on a supported host. Test default absence of NIC/shares, explicit network policy, resource/disk limits and safe capture/restore semantics. The provider must not expose host management authority to its guest.

See `../migration/archive-openvmm/nvx-integration.md`, `nvx-adapter-design.md`, and `nvx-security.md` for source contracts and implementation gates.
