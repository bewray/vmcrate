# NVX security and admission review

**Disposition:** NVX is a useful Linux/Windows microVM reference, not a portable security guarantee for this project. Evidence checked against Microsoft NVX `dev` docs on 2026-12-10; record the exact source and submodule revisions before adopting code.

## Host, artifacts, and control

NVX documents Linux/KVM, Linux/MSHV, and Windows/WHP execution. It does not document macOS/HVF. Therefore macOS must reject `backend=nvx` during capability validation, before creating or changing VM state. NVX currently offers downloadable host-specific packages; its checkout installs artifacts for `HEAD` or a nearest released ancestor, so do not use that implicit fallback in production. The repo tracks OpenVMM as a Git submodule on `feature/microvm/dev`; pin the NVX commit, exact OpenVMM gitlink commit, toolchain, guest kernel/initramfs and package digests, and verify the package manifest/checksums. Never resolve a moving branch or `latest` at runtime. [NVX host setup and package behavior](https://github.com/microsoft/nvx/blob/801b5785e429f031b50a99f630202ac0c66738c0/README.md), [project structure](https://github.com/microsoft/nvx/blob/801b5785e429f031b50a99f630202ac0c66738c0/doc/project-structure.md), [run guide](https://github.com/microsoft/nvx/blob/801b5785e429f031b50a99f630202ac0c66738c0/doc/run.md)

NVX separates the `nvx` library mechanisms from caller-owned policy/state; its CLI is outside the documented API. The library starts and supervises OpenVMM and verifies the control endpoint, but does not own durable state or locks. Integrate through a pinned library API or a separately reviewed adapter; do not assume a stable daemon, remote API, or compatibility with vmcrate RPC. Keep per-VM control endpoints private and authenticate each session. [System responsibilities](https://github.com/microsoft/nvx/blob/801b5785e429f031b50a99f630202ac0c66738c0/doc/design/1.3-system-components-and-responsibilities.md)

## Guest-facing defaults and admission gate

- No NIC is the safest default. When networking is requested, NVX requires its `portable` profile; its managed policy must explicitly set egress to `deny` and allow only reviewed destinations. The profile alone is not deny-default. [Network options](https://github.com/microsoft/nvx/blob/801b5785e429f031b50a99f630202ac0c66738c0/doc/run.md)
- No host mounts by default. NVX applies host-side read-only/write policy and overlap checks, but each enabled virtiofs share deliberately exposes host data and device attack surface. Scope any share to a dedicated per-VM directory; guest mount flags are not the access boundary. [Share checks](https://github.com/microsoft/nvx/blob/801b5785e429f031b50a99f630202ac0c66738c0/doc/run.md)
- NVX runs its Linux guest workload as fixed non-root UID/GID, without capabilities and with `no_new_privs`; this is guest-side hardening, not host process confinement or evidence of OpenHCL/Azure isolation. [Workload identity](https://github.com/microsoft/nvx/blob/801b5785e429f031b50a99f630202ac0c66738c0/doc/run.md)
- Fail closed before state mutation unless the host OS/architecture/backend, pinned artifacts, endpoint permissions/authentication, and requested device policy are all supported and verified. No macOS NVX runner exists in documented support. Establish host-process confinement separately on each admitted platform.

This review does not establish NVX support for every OpenVMM-supported architecture, nor production security for untrusted workloads on any host.
