# NVX provider design

**Disposition:** add NVX as an opt-in, separate microVM provider only after a minimal end-to-end provider exists. Keep Tart and Vetu on the current `Backend` interface and keep the OpenVMM full-VM path separate. This is a design record; it does not enable `backend=nvx` or claim runtime integration.

## Evidence and pin

The existing `Backend` trait in `src/backends/mod.rs` models named, reusable machine images: pull/clone, list/state/IP, persistent resource and disk changes, detached start, stop, and delete. `create`, `start`, and SSH-facing APIs depend on those semantics. NVX does not provide that model. Its CLI `run` is a foreground, one-shot microVM; its managed sandbox lifecycle is `provision → start → exec → stop → deprovision`, with workload layers and private state directories. It exposes neither Tart-style image cloning nor guest IP/SSH. The CLI also owns private state formats and downloads platform artifacts on first use when absent.

The better embedding point is NVX's Rust host library, not CLI-output parsing. Its documented host flow is `Runtime` + `VmConfig` → `vm::create` → `vm::spawn` → verified/authenticated `Launched::connect` → `vm::stop`. The optional `agent` feature drives the bundled guest protocol and returns workload stdout, stderr, and exit status. The library also exposes capture/restore/reattach mechanisms. It deliberately keeps no durable state and leaves VM directories, locking, recovery, artifact checks, and guest-space construction to the caller. The API is published as an unstable preview and requires exact version pinning. At this review, NVX HEAD was `ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c`, crate `nvx 0.2.0-alpha.1`, and its OpenVMM submodule commit was `8276c7830f4a3b0497b945172d29d3b03de48a6c`; these are review pins, not approved production pins. [Library guide](https://github.com/microsoft/nvx/blob/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c/doc/library.md), [NVX README](https://github.com/microsoft/nvx/blob/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c/README.md).

NVX documents Linux KVM/MSHV and Windows WHP. It does not document macOS/HVF. Its guest model is Linux with NVX-built kernel/initramfs and guest agent, not arbitrary Tart images. [Run guide](https://github.com/microsoft/nvx/blob/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c/doc/run.md).

## Smallest functional integration boundary

Keep `Backend` unchanged for Tart/Vetu. Add a distinct `NvxProvider`/microVM API, selected explicitly by a new NVX-specific command/config path only after it implements real lifecycle behavior. The provider should own the following domain:

1. Validate the host/hypervisor, artifact identity and digest, guest profile, resource limits, and device policy before creating project or VM state. Reject macOS, non-Linux guests, GUI, SSH/IP requests, arbitrary image cloning, and disk resize with explicit capability errors.
2. Create a private per-instance directory and durable record containing the pinned runtime identity, guest layer/initramfs, CPU/memory, device policy, and launch recovery data. Serialize lifecycle operations per instance and recover interrupted launches before reporting state.
3. Convert the accepted profile to NVX `Runtime` and `VmConfig`; call `vm::create`, `vm::spawn`, then `Launched::connect`. Keep the returned process handle/capability private and use the authenticated connection or NVX `agent` feature for guest workload execution and graceful stop.
4. Implement stop confirmation and removal using NVX's process/outcome contract. Preserve logs and state when shutdown or recovery is indeterminate; never report success based only on killing the wrapper process.

Do not route NVX through `create/start/ssh` or make it appear in generic `available_backends` until those callers have an explicit provider capability model. An NVX-specific CLI must state its Linux microVM/workload contract and supported operations. The first release should use no NIC and no host shares. Each optional device requires a separate policy and validation path; MAC is always rejected before mutation. Tart remains the macOS default and Vetu remains the Linux default.

## Implementation files and gates

After the product command shape is agreed, the minimum source surface is a new `src/backends/nvx.rs` (provider implementation, not `Backend`), a narrow provider trait/module in `src/backends/mod.rs`, dedicated NVX config for the exact SDK/runtime and guest artifact identity, and a command module that routes directly to the provider. `src/api.rs` should add a separate NVX capability/admission check without claiming it is a generic VM backend. Keep SDK types, guest protocol, and OpenVMM process handling inside the adapter. Tests should cover command/API lifecycle, recovery, unsupported feature rejection before state creation, and process-exit failure handling. Update English/Russian help and docs only when the command is implemented. Do not add the SDK or async dependencies until implementing the functional provider.

Before enabling it, pin the exact NVX crate source/version, OpenVMM submodule revision, compatible Rust toolchain, OpenVMM executable, guest kernel/initramfs and guest-layer digests. Prove create → boot-ready → authenticated guest command/output/exit → graceful stop → restart/recovery on each admitted host. Unit tests and dry-run CLI output are not runtime proof. No production adapter source was changed as part of this design.
