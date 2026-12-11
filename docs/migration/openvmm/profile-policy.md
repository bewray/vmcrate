# Proposed runtime profiles and policy

**Proposal only — not implemented.** Keep four choices separate. `BackendKind` selects the host runtime/hypervisor process (future `OpenVmm` adapter); a machine profile selects the guest hardware shape; a security policy sets allowed exposure; boot mode selects firmware or direct kernel loading. None implies the others. In particular, a microVM is not automatically secure, and “sandbox” is not a machine type.

| Axis | Proposed values | Meaning |
| --- | --- | --- |
| Backend | `tart`, `vetu`, future `openvmm` | Host runtime selection and capability gate. OpenVMM remains an evaluation only. |
| Machine profile | `vm`, `microvm` | `vm` is full device/UEFI support for general guests; `microvm` is a minimal device set and Linux-direct boot. This changes hardware, not trust. |
| Security policy | `trusted`, `sandbox` | `trusted` preserves explicitly opted-in capabilities subject to current mount/Docker warnings. `sandbox` defaults to no NIC, host shares/virtiofs, VNC, or host credentials/secrets. Apply the policy to either machine profile. |
| Boot mode | `uefi`, `direct` | UEFI for firmware-based guest boot; direct requires a compatible Linux kernel/initrd. Direct boot does not convert existing Tart/Vetu images. |

## Proposed resource configuration (not implemented)

- `vm`: evaluate existing resource defaults (4 vCPU, 4096 MiB RAM and 60 GB disk) against the selected guest image; accept explicit validated overrides. No OpenVMM full-VM preset has been measured.
- `microvm`: test 1 vCPU and 256 MiB as a boot baseline; an initrd-only guest needs no disk. Persistent variants require an explicitly sized, verified writable disk. Allow multiple named resource configurations, rather than fixing microVMs to an arbitrary CPU/RAM ceiling.

The first RPC harness used 2 vCPU/1024 MiB. A subsequent [minimal-profile PoC](minimal-profile-poc.md) verified Linux shell boot at 1 vCPU/256 MiB with clean RPC teardown. This proves that supplied kernel/initrd can boot; it does not establish a workload-ready default or host RSS. Define whether disk limits mean virtual capacity or host-allocated overlay; validate per-instance budgets and available host capacity before create/start and fail closed when limits cannot be met.

A sandbox policy must deny network devices, virtiofs/9p shares, VNC, and host credential injection unless an explicit reviewed capability overrides the default. Consomme user-mode NAT is guest egress and is not deny-default. Do not pass the host Docker socket under sandbox policy. Existing Tart/Vetu guest limits remain separate: Tart supports macOS/Linux guests; Vetu supports Linux. OpenVMM host support does not establish macOS guest compatibility.

## Security gate

Host process confinement is unresolved on macOS. In the pinned OpenVMM source, the sandbox crate documents Linux PAL support only; existing OpenVMM workers do not enable it. Do not claim hostile-AI isolation from `microvm`, `sandbox`, a guest boundary, or resource caps alone. Block sandbox-policy release on a host combination until process confinement, private per-VM RPC/serial endpoints, crash cleanup and egress policy are enforced and tested there. See [threat model](threat-model.md) and [capability matrix](capability-matrix.md).
