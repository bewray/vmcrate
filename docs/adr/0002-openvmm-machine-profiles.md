# ADR 0002: Additive OpenVMM backend with VM and microVM configurations

> **Superseded historical decision.** OpenVMM has been removed from vmcrate.
> MicroVM runtime now belongs to the separate `vmicro` repository, consumed as
> a pinned binary. Full-VM tracks are Tart (macOS), vetu (Linux), and Hyper-V
> (Windows). The proposal below records prior design only.

Status: accepted architecture; profile implementation remains gated by verified capabilities.

## Decision

Keep Tart and Vetu. Add OpenVMM behind the existing backend API; never convert or remove existing VMs implicitly. This supersedes the original engine-replacement objective and any Tart-retirement language in earlier migration notes.

OpenVMM is one backend with multiple machine configurations, not a separate backend for each preset. Keep four concepts distinct:

- Backend: Tart, Vetu, OpenVMM.
- Machine profile: full VM or microVM.
- Boot mode and guest: UEFI/disk or direct kernel/initrd, with explicit guest OS and ISA.
- Security policy: ordinary development or restricted sandbox. A microVM profile alone is not an isolation guarantee.

Use a small set of named defaults plus explicitly validated CPU/RAM/disk overrides. Persist the resolved effective configuration per VM, including immutable boot artifact identity, devices, backend, guest OS/architecture, profile and security policy. Do not rely on a changing global preset when restarting an existing VM. Reject unsupported combinations before creating state or launching OpenVMM.

## Proposed configurations (not CLI features)

| Configuration | Boot and storage | Devices and resources | Intended use |
| --- | --- | --- | --- |
| microVM minimal | ARM64 Linux direct kernel + initrd; ephemeral RAM root; no persistent disk required | 1 vCPU; 256 MiB candidate, verify with the selected kernel/initrd; serial diagnostics; no NIC, display or host shares | Small boot baseline; add a tested guest agent for useful jobs |
| microVM persistent | Direct kernel + validated root filesystem/disk format | Explicit disk quota and CPU/RAM; vsock guest channel if verified; networking opt-in | Repeatable agent/development workloads |
| full VM | Guest-compatible UEFI firmware + bootable disk/image; optional direct boot where appropriate | Larger resource defaults; optional validated NIC, display and shares | Conventional development/testing VM |

Only the first profile's boot feasibility is being measured now. Full UEFI image boot, persistent microVM disks and production guest execution require separate live tests. Existing 2-vCPU/1-GiB direct-boot evidence is not evidence of full UEFI compatibility.

## Constraints

MicroVM device reduction must use flags supported by the pinned host backend; prefer MMIO where ARM64 direct boot requires it. No NIC means omit the NIC entirely: `--virtio-net none` creates a device and is not a network-isolation setting. Omit graphics for headless profiles. Disabled host shares and network do not establish host process confinement.

Sandbox policy independently denies NIC, host shares, Docker sockets and host credentials by default, and limits CPU/RAM/disk. Vsock cannot grant host-management authority. Resource allocation is distinct from measured VMM RSS or guest working set. The minimal test initrd is not a production image.

## Delivery

First validate and document profiles on the M3 host. Then implement one small OpenVMM adapter, capability checks, explicit profile configuration and isolated lifecycle ownership. Preserve the current `vmcrate` CLI; any future profile syntax is designed and tested during implementation. Do not publish speculative CLI examples as working commands. Linux/Windows stay untested until real host runs exist.
