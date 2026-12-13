# OpenVMM migration blockers and next gates

## Must clear before implementation

1. **macOS ARM64 runtime:** v0.6.0 source has a cross-Unix virtio-vsock/UDS relay and Petri Pipette handshake, but no upstream macOS/HVF test target. Verify real ARM64 Linux boot and guest exec. The Petri Incubator helper itself hard-gates OpenVMM to x86_64 Linux, so it is not a ready-made macOS test command. Pipette is test infrastructure, not a product API.
2. **Guest ISA policy:** no source found promising x64 guest emulation on Apple Silicon HVF. Decide whether macOS ARM users get ARM64 guests only, or require a separately justified emulator/backend.
3. **Windows ARM64 coverage:** host architecture is documented, but run a real ARM64 Windows guest with required virtio drivers, disk/network, boot and command agent before advertising it.
4. **Security contract:** define per-VM RPC socket permissions, no-auth VNC handling, guest command authorization, share allowlists/read-only defaults, network ingress/egress, secret exposure and cleanup. VM isolation does not by itself secure host mounts.
5. **Version compatibility:** gRPC/ttrpc is explicitly evolving and Petri/Pipette APIs are not stable. Pin upstream, proto, firmware and guest agent; build a version adapter and compatibility tests before a production migration.
6. **State semantics:** verify snapshot/restore compatibility across disk, memory, network, agent connections and filesystem identity. Upstream supports snapshots, but host filesystem attachments require identity/policy validation; do not promise transparent VM cloning from this alone.

## Research decisions

- Start POC only on macOS ARM64 + Linux ARM64, using OpenVMM standalone; keep OpenHCL out of the compatibility abstraction.
- Treat x64 guests on macOS ARM64 as unsupported unless the POC demonstrates a supported accelerator/emulation mode.
- Keep OpenVMM behind an external process protocol. Do not depend on mesh internals or assume a stable Rust crate API.
- NVX is a reference for OpenVMM microVM work, but its current documented execution backends do not include macOS. MXC's MicroVM backend is NVX on Windows x64; its macOS default is Seatbelt. Quicksand is a different QEMU implementation.

## Validation performed

- Primary-source web searches and official guide/repository checks; read-only inspection of v0.6.0 `petri`, `pipette`, virtio-vsock relay, and CLI source.
- `git ls-remote` source heads captured in `research.md`.
- No build, install, runtime execution, or tests performed by Research. Parent-reported host is Darwin ARM64 and has no OpenVMM binary in PATH/Homebrew; Runtime agent is handling bounded build/boot POC.
