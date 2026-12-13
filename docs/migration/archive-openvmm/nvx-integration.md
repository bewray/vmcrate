# NVX integration assessment

**Recommendation:** treat NVX as a separate, opt-in Linux workload backend/provider, not as a transparent implementation of the existing Tart VM contract or the standalone OpenVMM v0.6.0 profile. Keep Tart and the existing OpenVMM path intact. The provider boundary must make NVX's distinct guest image, init agent, and lifecycle explicit; do not reuse persisted backend identifiers or imply arbitrary guest-image compatibility.

## Verified contract

- Source observation: [`microsoft/nvx` commit `ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c`](https://github.com/microsoft/nvx/tree/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c), dated 2026-12-10; submodule `openvmm` is pinned to `8276c7830f4a3b0497b945172d29d3b03de48a6c` on `feature/microvm/dev`. The NVX crate is `0.2.0-alpha.1`, MIT, Rust 1.89+, published as a preview whose API may change; callers are told to pin an exact version ([Cargo.toml](https://github.com/microsoft/nvx/blob/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c/nvx/Cargo.toml), [library guide](https://github.com/microsoft/nvx/blob/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c/doc/library.md)).
- Preferred integration is the Rust library, not a child CLI. Its host lifecycle is `Runtime` + `VmConfig` -> `vm::create` -> `vm::spawn` -> verified `Launched::connect` -> `vm::stop`. Optional `agent` feature speaks NVX's guest protocol for workload execution and streams stdout, stderr, and exit status. The library also defines capture/restore/reattach workflows, but callers own durable state, private VM directories, artifact checks, and guest images.
- The CLI is `nvx run` (e.g. `nvx run --guest ubuntu --memory-mib 512`). Its packaged direct OpenVMM invocation is NVX-specific: `./bin/openvmm --single-process --machine microvm --processors 1 --hypervisor kvm --memory 128M --kernel guest/vmlinux --initrd guest/initramfs.cpio.gz --virtio-console console`. Windows docs use WHP; Linux docs use KVM/MSHV. The fixed topology, NVX kernel/initrd, layered Linux root and `nvx-init` agent are material runtime requirements ([run guide](https://github.com/microsoft/nvx/blob/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c/doc/run.md)).

## Boundaries and blockers

The published host-crate targets list Linux and Windows; README runtime instructions cover Linux KVM/MSHV and Windows WHP only. Source says its Unix host code compiles on non-Linux Unix such as macOS, which is compile support, not evidence of macOS OpenVMM/HVF runtime support. NVX cannot currently be claimed available on macOS. It is also not an OCI/image-conversion layer for arbitrary Tart guests: workload roots and the guest-side NVX agent are part of its designed contract. Before implementation, decide whether this narrower Linux workload/sandbox product mode is acceptable, then pin the crate and its matching package artifacts and run a platform-specific acceptance POC. Do not promise a portable NVX snapshot or OCI clone; its snapshot format is tied to matching runtime/configuration and guest cooperation.

## Source links

- [README and supported runtime examples](https://github.com/microsoft/nvx/blob/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c/README.md)
- [Library lifecycle and caller responsibilities](https://github.com/microsoft/nvx/blob/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c/doc/library.md)
- [Crate manifest and features](https://github.com/microsoft/nvx/blob/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c/nvx/Cargo.toml)
- [Pinned submodule entry](https://github.com/microsoft/nvx/tree/ef3cd2f777dc3ab29a86a0f3c67241cf08d55b0c/openvmm)
