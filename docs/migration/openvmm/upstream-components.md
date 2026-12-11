# Upstream component map

Research snapshot 2026-12-10. Current OpenVMM main HEAD observed: `89db53c8efc5f7e1c03175cf7199dc2b80588915`. POC pin selected by architect: v0.6.0 `f5fbeb5b0eacb8540bdf2a7103d747e756260b65`; main evidence must not be presumed identical at this tag.

| Need | Upstream candidate | Limits / decision |
|---|---|---|
| VM lifecycle | Standalone OpenVMM CLI or gRPC/ttrpc Unix socket (`--rpc`) | Lifecycle calls exist; protocol compatibility is not guaranteed. Pin binary and `vmservice.proto`; prefer a narrow adapter. [RPC](https://openvmm.dev/guide/reference/openvmm/management/grpc.html) |
| Guest command execution | Pipette + host client | Petri test agent, not supported product API. Execute, transfer, stdout/stderr, exit status and shutdown. v0.6.0 source has a host Unix listener bridged to guest virtio-vsock; host AF_VSOCK alternative is Linux-only. macOS/HVF end-to-end is still a POC question; see [guest-agent assessment](guest-agent-assessment.md). [Pipette](https://openvmm.dev/guide/dev_guide/tests/pipette.html) |
| Network | Consomme | User-mode NAT/proxy with DNS/DHCP; explicit inbound forwarding. No multicast discovery. [Consomme](https://openvmm.dev/guide/reference/backends/consomme.html) |
| Host shares | virtio-fs or virtio-9p | Do not treat the export as a security boundary by itself. Use narrow roots, read-only by default, explicitly designed guest mapping, and regression tests for symlink/traversal. Upstream hardening rejects unsafe opens. |
| Console | Serial socket/terminal or VNC | VNC no authentication; localhost default. Serial is safer for logs and headless diagnostics. |
| Disk | Raw image, VHD/VHDx, Linux blockdev, HTTP | Raw/VHD/VHDx/blockdev/HTTP backends are documented. Import, resize, clone, copy-on-write and OCI semantics are unverified; evaluate upstream reuse before designing adaptation. |
| Save/restore | OpenVMM snapshots | CLI documents snapshot restore using same boot/device flags. It does not establish all-device support or a Tart clone/rollback contract; filesystem attachment identity needs separate verification. |
| Internal modularity | Mesh | Internal Rust component messaging / workers, not an externally documented stable embedding API. Worker child processes are same-binary subprocesses, not stable external plugin processes. [Mesh](https://openvmm.dev/guide/reference/architecture/openvmm/mesh/usage.html) |
| OpenHCL | Paravisor mode | Separate deployment model, guest partition/VTL and VMBus control plane. Not the external host VMM API for this migration. |

OpenVMM is MIT licensed. NVX, MXC, Quicksand, and openvmm-deps each have independent MIT root licenses (verify at the pinned revision); bundled firmware, guest images, kernels, drivers and transitive build dependencies require separate license review before redistribution. `openvmm-deps` supplies development/test artifacts and is not itself the guest runtime. `mxc` uses NVX only for Windows x64 microVM; it does not supply macOS OpenVMM execution. `quicksand` is QEMU-based and must not be represented as OpenVMM.
