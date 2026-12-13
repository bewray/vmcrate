# ADR 0001: External OpenVMM runtime, gated migration

> **Superseded historical decision.** OpenVMM has been removed from vmcrate.
> MicroVM runtime now belongs to the separate `vmicro` repository, consumed as
> a pinned binary. Full-VM tracks are Tart (macOS), vetu (Linux), and Hyper-V
> (Windows). The proposal below records prior research only.

Status: OpenVMM evaluation only. ADR 0002 supersedes the engine-replacement framing with an additive OpenVMM backend and multiple configurations. User canceled Tart deletion; Tart must remain an active backend.

## Context

The current product is `vmcrate`, a Rust CLI with Tart/Vetu adapters, backend-neutral dispatch, SSH/SCP guest operations, persisted backend identity, mount policy, and host-held credentials. The migration must preserve working behavior and the existing public command names. Research documents standalone OpenVMM on macOS ARM64/HVF, Linux ARM64/x64 KVM, and Windows ARM64/x64 WHP, but documentation is not a live platform test. OpenHCL and Azure guarantees do not establish standalone compatibility.

## Decision

Manage an upstream OpenVMM executable through a small Rust adapter. Prefer pinned lifecycle gRPC/ttrpc where the selected release supports it; use argument-vector process invocation only for necessary gaps. Keep upstream protocol types private to the adapter. Do not fork, embed Mesh, introduce a daemon or rewrite the UI until concrete lifecycle/concurrency needs justify it. Keep the existing API boundary; a daemon is a possible later owner of it, not a prerequisite for the PoC.

The first PoC candidate is OpenVMM v0.6.0 commit `f5fbeb5b0eacb8540bdf2a7103d747e756260b65`. This is a source pin for evaluation, not an approved distributable dependency. Record the binary, proto, firmware, kernel/rootfs and guest-agent hashes separately. Current upstream main research is contextual and must be rechecked against this pin.

Initial guest policy uses the host ISA with hardware acceleration. Do not promise x64 guests on Apple Silicon or migrate existing macOS guest images to Linux. Keep platform, hypervisor backend, and guest OS separate.

A VM has a unique stable ID, private state directory and endpoint, retained child process ownership, crash detection and explicit recovery rules. Recovery must verify process identity and state rather than trust a stored PID. Lifecycle and guest endpoints must be separate; the guest receives no host-management authority.

Full VM and microVM are machine profiles, while sandbox is an independent security policy; a microVM is not automatically secure. The accepted additive architecture and proposed profile configurations are in [ADR 0002](0002-openvmm-machine-profiles.md). Restricted policy defaults to no NIC, display, host shares or host credentials, with bounded resources and minimal devices. Consomme NAT does not enforce deny-default egress. VNC is optional and loopback-only; headless mode does not enable display devices. Pipette is test infrastructure; adopting its protocol for a product requires a security and compatibility decision.

## Gate and consequences

Before implementing each OpenVMM capability, demonstrate on the M3 host: hardware-accelerated ARM64 Linux boot, private lifecycle RPC, programmatic guest command/output/exit status, clean shutdown/crash cleanup, and explicit network/filesystem behavior. Preserve logs of failures. Only claim tested combinations. Source availability, unit mocks and guide entries cannot satisfy this gate.

Retain Tart as an active backend. The user explicitly canceled its deletion during evaluation. Do not remove Tart source, binaries, VMs, images or configuration, even if the OpenVMM PoC succeeds. Archive the exact starting commit in Git and preserve the dirty workspace separately. No automatic state/image conversion, deletion of existing VMs, or external publication is authorized.

Alternatives considered: NVX may offer reusable microVM components but currently does not establish the required macOS runner; MXC macOS Seatbelt does not meet mandatory hardware virtualization; Quicksand uses QEMU and is a different engine. These are research references, not silent substitutes for OpenVMM.

## Verification

See `../migration/archive-openvmm/validation.md`, `poc-report.md`, `platform-support.md`, and `threat-model.md`. The additive backend Definition of Done remains open until boot, guest execution, full VM UEFI/disk support, profile checks, platform validation and real benchmarks are evidenced.
