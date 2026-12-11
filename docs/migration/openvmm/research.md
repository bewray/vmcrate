# OpenVMM migration research

Research snapshot: 2026-12-10. Primary-source scope only; platform execution was not performed here. OpenVMM upstream `microsoft/openvmm` main HEAD observed via `git ls-remote`: `89db53c8efc5f7e1c03175cf7199dc2b80588915` (commit date 2026-12-10). Latest release observed: v0.6.0, commit `f5fbeb5b0eacb8540bdf2a7103d747e756260b65` (released 2026-12-02 per [releases](https://github.com/microsoft/openvmm/releases)). Architect selected v0.6.0 for the POC. Current main is evidence only; no production dependency pin is chosen pending POC and feature-parity review.

## Decision

Proceed to a narrow macOS ARM64 proof of concept, not a full migration yet. The official guide documents standalone OpenVMM on macOS/AArch64 using Hypervisor.framework (`hvf`) and a single executable. This supports the feasibility of hardware-accelerated ARM64 guests on an M-series Mac. It does not document x86_64 guest emulation on that host. Windows x64 and ARM64 hosts use WHP; Linux x64 and ARM64 use KVM, with MSHV also listed (MSHV guest architecture limitations apply).

The management server can expose lifecycle gRPC/ttrpc over a Unix socket. The docs explicitly say the API evolves and compatibility is not guaranteed. Pipette supports guest command execution, but it is test infrastructure with an evolving protocol, not a product management API. Its documented transports are vsock or TCP. The existence of `--virtio-vsock-path` as a Unix relay is documented, but the v0.6.0 source includes a Unix socket host listener relayed to guest virtio-vsock and a Pipette accept/handshake path without Linux-only cfg; only the separate kernel AF_VSOCK transport is Linux-only. Thus macOS guest-exec transport is implemented in upstream source, but macOS/HVF end-to-end operation is **unverified** by upstream test targets and local runtime. POC should validate it with ARM64 Linux, command execution, output/exit capture, and stop/restart. Do not claim secure execution until guest agent identity/authentication, host socket permissions, mount policy, network policy, and failure behavior are specified and demonstrated.

## Architectures and components

| Component | Evidence and migration implication |
|---|---|
| Standalone OpenVMM | Official guide says macOS AArch64/HVF; Windows x64/ARM64 WHP; Linux x64/ARM64 KVM/MSHV. Standalone is distinct from OpenHCL paravisor mode. [Guide](https://openvmm.dev/guide/user_guide/openvmm.html) |
| OpenHCL | Same project, but a paravisor running within a guest partition. Its VMBus/VTL2 role does not imply a host-side API contract for vmcrate. [Introduction](https://openvmm.dev/guide/) |
| gRPC/ttrpc | `--rpc path=...[,transport=...]` starts a Unix-socket RPC server; lifecycle includes Create/Teardown/Pause/Resume/Wait/Capabilities/Properties. `vmservice.proto` is authoritative for the pinned revision; compatibility is not guaranteed. [RPC guide](https://openvmm.dev/guide/reference/openvmm/management/grpc.html) |
| Pipette | Guest agent used by Petri for exec, file transfer, output and shutdown, over VSocket or TCP. Explicitly test infrastructure with changeable API/wire format. v0.6.0 source wires a cross-Unix host UDS listener to the guest virtio-vsock relay, but macOS/HVF runtime is unverified. [Pipette guide](https://openvmm.dev/guide/dev_guide/tests/pipette.html) |
| Consomme | User-mode network backend: outbound TCP/UDP, DNS, DHCP and explicit host-port forwarding; no general multicast/broadcast and limited ICMP errors. [Consomme guide](https://openvmm.dev/guide/reference/backends/consomme.html) |
| Mesh | Internal Rust channels/RPC for OpenVMM components, including cross-process workers. Not an externally documented stable embedding API or the external VM lifecycle API. [Mesh guide](https://openvmm.dev/guide/reference/architecture/openvmm/mesh/usage.html) |
| Devices | Guide lists virtio-fs/9p/net/pmem, VMBus devices, serial, NVMe, vTPM; VNC graphics; image/VHD/VHDx/blockdev/HTTP storage; CLI, gRPC and ttrpc. Feature availability varies by host/build. [Feature list](https://openvmm.dev/guide/user_guide/openvmm.html) |
| Security | VNC defaults to localhost and has no authentication; don't expose it to untrusted networks. For virtio-fs, export narrowly and apply path policy; upstream release notes document unsafe-open rejection. VM isolation alone does not make host shares safe. [VNC](https://openvmm.dev/guide/reference/openvmm/graphical_console.html), [security fix](https://github.com/microsoft/openvmm/releases) |

## Adjacent projects

NVX is a useful OpenVMM-based microVM implementation reference, with guest build/runtime and security work. Its documented supported runtime backends are Linux KVM/MSHV and Windows WHP; it does not establish macOS runtime support. At snapshot, `microsoft/nvx` dev HEAD was `801b5785e429f031b50a99f630202ac0c66738c0` (commit date 2026-12-10); `.gitmodules` names OpenVMM submodule branch `feature/microvm/dev`, so pin the actual submodule commit before adopting code. [NVX](https://github.com/microsoft/nvx). Its repository LICENSE is MIT.

MXC exists as an SDK for policy-driven containment; its README identifies MicroVM as NVX on Windows x64 and macOS as Seatbelt, not OpenVMM. It is not a cross-platform OpenVMM integration answer. HEAD observed: `635879ac3d9c573280bc4b0d08bdc295e3c400c8` (commit date 2026-12-10); its `LICENSE.md` is MIT. [MXC](https://github.com/microsoft/mxc)

Quicksand exists, but is a Python/QEMU-based VM sandbox, not an OpenVMM component; it documents macOS/Linux/Windows and ARM64/x64. HEAD observed: `9e7c48220962b03e05ef943f80286236560d89b2` (commit date 2026-12-07); repository LICENSE is MIT. [Quicksand](https://github.com/microsoft/quicksand)

`openvmm-deps` is a real Microsoft repo for test/build dependencies and kernel/firmware artifacts, not a required standalone runtime daemon. HEAD observed: `26037dc8af673b89cba6a9ed716c856085d38293` (commit date 2026-12-02); repository LICENSE is MIT. Its README warns some ARM64 MSHV firmware is development/test-only. [openvmm-deps](https://github.com/microsoft/openvmm-deps)

## Availability and licensing

OpenVMM is MIT licensed; related repositories above have independent MIT root licenses, but bundled guests, firmware, drivers and transitive dependencies require separate license review before redistribution. A standalone executable can be built locally; upstream CI also publishes platform artifacts but access requires GitHub sign-in. No OpenVMM binary was present in the parent-reported PATH/Homebrew check; no binaries were downloaded or built in this research. Documented macOS runtime is ARM64; x64 guest-on-ARM is not established. Management RPC is available but unstable; Pipette is code/test infrastructure, not a stable public API. No product support matrix or signed/published vmcrate integration binary was found in this scoped research.

## Source pinning

Use Architect’s v0.6.0 POC pin `f5fbeb5b0eacb8540bdf2a7103d747e756260b65`; compare any required main-only feature against that tag before adopting. Record exact firmware, guest kernel/image, guest agent, OpenVMM binary checksum, and API proto hash. HEADs above are dated observations, not production dependency pins.
