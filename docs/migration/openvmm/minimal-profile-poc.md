# OpenVMM ARM64 minimal-profile feasibility check

**Result:** the pinned OpenVMM v0.6.0 build boots the project's smallest tested Linux ARM64 profile on the local M3 Max: 1 vCPU, 256 MiB RAM, direct kernel/initrd boot, no NIC, disk, host share, or VNC. This proves a minimal direct-boot configuration on this host. It does not prove a security boundary, performance claim, or broad image compatibility.

## Host and inputs

- Host: macOS 27.0, arm64, Apple M3 Max.
- OpenVMM: tag `openvmm-v0.6.0`, commit `f5fbeb5b0eacb8540bdf2a7103d747e756260b65`.
- Guest: Microsoft OpenVMM test Linux kernel 6.18.33, ARM64, and its BusyBox test initrd. These are sample boot artifacts, not a general distro image.
- Existing source build, firmware, kernel and initrd artifacts from `cargo xflowey restore-packages aarch64` were reused. No VM image, package-manager install, Tart operation, or production source change was involved.

## Reproduction and actual output

The run directory was created with mode `0700`; the server was launched with `umask 077` and a unique Unix RPC socket. A separate Rust ttrpc client sent `CapabilitiesVM`, `CreateVM`, and `ResumeVM` for a `VmConfig` with `memory_mb=256`, `processor_count=1`, ARM64 direct boot and one serial relay. The default device list is empty. After boot it mounted `/proc` inside the test guest and queried `/proc/meminfo` and `/proc/cpuinfo` over the serial shell.

Observed lines from the captured run:

```text
Linux version 6.18.33 ...
smp: Brought up 1 node, 1 CPU
Run /bin/sh as init process
MemTotal:         237104 kB
1
5
GUEST_FACTS_OK
TEARDOWN_VM_OK
QUIT_OK
```

The `1` is the guest's `/proc/cpuinfo` processor count; `5` is a shell arithmetic command used as a completion marker. The kernel reports less usable RAM than the configured 256 MiB, as expected from guest reservations; this is a bootability check, not a memory-accounting benchmark. `QUIT_OK` completed and the OpenVMM manager exited with status 0. No second profile was needed, so the 512 MiB fallback was not run.

Full transcript and exact command are in `runtime/profile-poc/run-256m-11f4b5a3/client.log` and `command.txt`; the manager log is `server.log`. The disposable RPC harness source and lockfile are under `runtime/profile-poc/`.

## Scope for backend planning

The earlier 2-vCPU/1-GiB OpenVMM RPC POC also booted this sample guest and executed a shell command (`runtime/rpc-poc-client3.log`). That establishes a larger resource profile through the same management API. Neither test booted an imported UEFI distro image or persistent disk. OpenVMM v0.6.0 exposes an evolving Unix-socket gRPC/ttrpc API and documents one VM per process; an additive vmcrate backend therefore needs pinned protocol compatibility and per-VM process supervision. SSH readiness, guest-agent transport, image import/export, persistent storage, networking, shares, snapshots, and production lifecycle/recovery remain unverified. The tiny profile is a resource configuration only; it is not evidence of additional isolation beyond OpenVMM's documented VM behavior.
